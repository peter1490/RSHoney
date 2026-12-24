//! Response times (docs/03 §10, §11): a decoy against the reference, with a control that says
//! whether this machine can judge them at all.
//!
//! Three arms are measured in interleaved rounds, in a random order within each round: the
//! reference, the reference again (its own separate connections) and the decoy, each through an
//! equivalent local path. One sample is the time from the end of a request to the first byte of
//! its answer, on a fresh connection.
//!
//! The test per route class is the two-sample Kolmogorov–Smirnov test with exact p-values,
//! Holm–Bonferroni over the classes and the stratified van Elteren omnibus test
//! ([`crate::differ::timing_family`]), at a family-wise level of 5 %. Two conditions must hold
//! before its answer about the decoy counts:
//!
//! 1. **A/A**: the test finds no difference between the reference and itself. If it does, the
//!    machine's noise, or its drift, already exceeds what the test would blame on a decoy.
//! 2. **Power**: a shift of `shift_us` in one class alone, slower or faster, would be found.
//!    Estimated for every class by splitting the reference's own samples (both of its sets)
//!    into two at random, shifting one part and testing them at the strictest level of the
//!    family: at least [`MIN_POWER`] of [`POWER_TRIALS`] splits must show it. If not, a pass
//!    would only say that nothing was seen.
//!
//! Otherwise the measurement is refused: *not measured*, never passed or failed. The same holds
//! where the two medians of the reference itself are more than `shift_us` apart: no pass when
//! that happens in any class, and no failure when every difference found lies in such classes
//! (or only the omnibus test sees one): the reference then moves as much as what is judged.
//! Nor is a decoy passed whose median is more than `shift_us` from the reference's, even when
//! the test on the distributions finds nothing.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_profile::{CheckRecord, CheckState};
use serde::{Deserialize, Serialize};

use crate::capture::rig::{RigConfig, RunIds, run_probe};
use crate::corpus::{Probe, RecvSpec, Step, TransportKind, Until};
use crate::differ::{DiffOptions, TimingClass, timing_family};
use crate::stats::{ks_critical_d, ks_distance, median_u64, quantile_u64};
use crate::target::TargetDef;

/// Splits of the power estimate, for each class and direction.
pub const POWER_TRIALS: u32 = 200;
/// Share of them in which a shift must be found for a run to judge at all.
pub const MIN_POWER: f64 = 0.9;

/// Samples of one arm, per class, in µs.
pub type Samples = BTreeMap<String, Vec<u64>>;

/// Settings of a timing measurement.
#[derive(Clone, Debug, PartialEq)]
pub struct TimingOptions {
    /// Rounds, and so samples per class and arm.
    pub samples: usize,
    /// Fewest samples per class and arm for a verdict.
    pub min_samples: usize,
    /// The shift the test must be able to see.
    pub shift_us: u64,
    /// Family-wise level of the test.
    pub alpha: f64,
    /// Rounds run before the measurement and thrown away.
    pub warmup: usize,
    /// Most route classes measured.
    pub max_classes: usize,
    /// Most probes of one class, taken in turn.
    pub probes_per_class: usize,
}

impl Default for TimingOptions {
    fn default() -> Self {
        Self {
            samples: 40,
            min_samples: 20,
            shift_us: 1000,
            alpha: 0.05,
            warmup: 2,
            max_classes: 10,
            probes_per_class: 3,
        }
    }
}

/// The verdict of a timing measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimingVerdict {
    Passed,
    Failed,
    /// This run cannot tell; nothing is claimed about the decoy.
    Refused,
}

/// One route class.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassTiming {
    pub class: String,
    /// Samples of the reference and of the decoy.
    pub samples: usize,
    pub reference_median_us: u64,
    pub control_median_us: u64,
    pub decoy_median_us: u64,
    /// Median of the latency distribution the bundle's class of this name pads to, when it has
    /// one: what the reference took when the bundle was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_median_us: Option<u64>,
    /// Interquartile range of the reference.
    pub reference_iqr_us: u64,
    /// Holm-adjusted p-value of reference against decoy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p_adjusted: Option<f64>,
    /// `Some(false)`: the decoy's times differ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passed: Option<bool>,
}

/// What a timing measurement found.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimingReport {
    pub verdict: TimingVerdict,
    /// Why.
    pub reason: String,
    /// The statistical test and its conditions, in words.
    pub procedure: String,
    pub shift_us: u64,
    pub alpha: f64,
    pub classes: Vec<ClassTiming>,
}

impl TimingReport {
    fn refused(opts: &TimingOptions, reason: impl Into<String>) -> Self {
        Self {
            verdict: TimingVerdict::Refused,
            reason: reason.into(),
            procedure: procedure(opts),
            shift_us: opts.shift_us,
            alpha: opts.alpha,
            classes: Vec::new(),
        }
    }

    /// The `timing` record of a measurement. A refusal is not measured.
    pub fn record(&self) -> CheckRecord {
        CheckRecord {
            state: match self.verdict {
                TimingVerdict::Passed => CheckState::Passed,
                TimingVerdict::Failed => CheckState::Failed,
                TimingVerdict::Refused => CheckState::NotMeasured,
            },
            value: None,
            detail: match self.verdict {
                TimingVerdict::Refused => format!("refused: {}", self.reason),
                _ => self.reason.clone(),
            },
        }
    }
}

fn procedure(opts: &TimingOptions) -> String {
    format!(
        "interleaved rounds of reference, reference again (control) and decoy in random order; \
         two-sample Kolmogorov-Smirnov per route class (exact), Holm-Bonferroni over the classes \
         and the van Elteren omnibus, family-wise level {alpha}; at least {n} samples per class \
         and arm. Refused when the control differs from the reference; when a shift of {shift} \
         µs in one class alone, either way, is found in fewer than {power:.0} % of {trials} \
         random splits of the reference's samples at the strictest level of the family; when \
         the two sets of the reference have medians \
         more than {shift} µs apart (for a pass: in any class; for a failure: in every class it \
         rests on); and no pass when a decoy median is more than {shift} µs from the \
         reference's",
        alpha = opts.alpha,
        n = opts.min_samples,
        shift = opts.shift_us,
        power = MIN_POWER * 100.0,
        trials = POWER_TRIALS,
    )
}

fn diff_options(opts: &TimingOptions) -> DiffOptions {
    DiffOptions {
        timing_alpha: opts.alpha,
        timing_min_samples: opts.min_samples,
        ..DiffOptions::default()
    }
}

/// The classes the test rejects.
fn rejected(classes: &[TimingClass]) -> Vec<String> {
    classes
        .iter()
        .filter(|c| c.passed == Some(false))
        .map(|c| c.class.clone())
        .collect()
}

fn names(v: &[String]) -> String {
    let shown: Vec<&str> = v.iter().take(4).map(String::as_str).collect();
    let more = v.len().saturating_sub(shown.len());
    if more > 0 {
        format!("{} and {more} more", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

/// The next number of a fixed sequence (splitmix64), so that one set of samples has one
/// verdict.
fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut x = *state;
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// The share of random splits of `pool` into sets of `n` and the rest in which the test of one
/// class finds, at `level`, a shift of `shift` µs of the second set (slower when `slower`, else
/// faster). The samples of `pool` are draws from one distribution, so every split is two
/// independent sets of them, as the reference's two sets are.
fn power(pool: &[u64], n: usize, shift: u64, slower: bool, level: f64, seed: u64) -> f64 {
    let m = pool.len().saturating_sub(n);
    // The smallest distance the test rejects at this level.
    let Some(critical) = ks_critical_d(n, m, level) else {
        return 0.0;
    };
    let mut state = seed;
    let mut order: Vec<u64> = pool.to_vec();
    let mut found = 0u32;
    for _ in 0..POWER_TRIALS {
        for i in (1..order.len()).rev() {
            let r = next(&mut state) % (u64::try_from(i).unwrap_or(0) + 1);
            order.swap(i, usize::try_from(r).unwrap_or(0));
        }
        let (first, second) = order.split_at(n.min(order.len()));
        let mut a: Vec<f64> = first.iter().map(|&x| x as f64).collect();
        let mut b: Vec<f64> = second
            .iter()
            .map(|&x| match slower {
                true => x.saturating_add(shift) as f64,
                false => x.saturating_sub(shift) as f64,
            })
            .collect();
        a.sort_by(f64::total_cmp);
        b.sort_by(f64::total_cmp);
        if ks_distance(&a, &b).is_some_and(|d| d >= critical - 1e-9) {
            found += 1;
        }
    }
    f64::from(found) / f64::from(POWER_TRIALS)
}

/// The class, direction and share of the weakest power below [`MIN_POWER`], if any.
fn unseen_shift(
    reference: &Samples,
    control: &Samples,
    opts: &TimingOptions,
) -> Option<(String, bool, f64)> {
    // Holm rejects a single difference only at the strictest level of the family: the classes
    // and the omnibus test.
    let level = opts.alpha / (reference.len() + 1) as f64;
    let mut weakest: Option<(String, bool, f64)> = None;
    for (i, (class, r)) in reference.iter().enumerate() {
        let mut pool = r.clone();
        pool.extend(control.get(class).into_iter().flatten().copied());
        for slower in [true, false] {
            let seed = (i as u64) * 2 + u64::from(slower) + 1;
            let p = power(&pool, r.len(), opts.shift_us, slower, level, seed);
            if p < MIN_POWER && weakest.as_ref().is_none_or(|w| p < w.2) {
                weakest = Some((class.clone(), slower, p));
            }
        }
    }
    weakest
}

/// Judges the three arms. Pure: every condition of a verdict is here.
pub fn judge(
    reference: &Samples,
    control: &Samples,
    decoy: &Samples,
    opts: &TimingOptions,
) -> TimingReport {
    if reference.is_empty() {
        return TimingReport::refused(opts, "no route class was measured");
    }
    for (class, r) in reference {
        let n = [
            r.len(),
            control.get(class).map_or(0, Vec::len),
            decoy.get(class).map_or(0, Vec::len),
        ]
        .into_iter()
        .min()
        .unwrap_or(0);
        if n < opts.min_samples {
            return TimingReport::refused(
                opts,
                format!(
                    "class {class} has {n} answered samples in an arm, fewer than {}",
                    opts.min_samples
                ),
            );
        }
    }
    let diff = diff_options(opts);
    let classes: Vec<ClassTiming> = {
        let (test, _, _) = timing_family(reference, decoy, &diff);
        reference
            .iter()
            .map(|(class, r)| {
                let c = control.get(class).map(Vec::as_slice).unwrap_or_default();
                let d = decoy.get(class).map(Vec::as_slice).unwrap_or_default();
                let t = test.iter().find(|t| &t.class == class);
                ClassTiming {
                    class: class.clone(),
                    samples: r.len().min(d.len()),
                    reference_median_us: median_u64(r),
                    control_median_us: median_u64(c),
                    decoy_median_us: median_u64(d),
                    profile_median_us: None,
                    reference_iqr_us: quantile_u64(r, 0.75).saturating_sub(quantile_u64(r, 0.25)),
                    p_adjusted: t.and_then(|t| t.p_adjusted),
                    passed: t.and_then(|t| t.passed),
                }
            })
            .collect()
    };
    let report = |verdict, reason: String| TimingReport {
        verdict,
        reason,
        procedure: procedure(opts),
        shift_us: opts.shift_us,
        alpha: opts.alpha,
        classes: classes.clone(),
    };

    let (aa, aa_passed, _) = timing_family(reference, control, &diff);
    if aa_passed != Some(true) {
        let found = rejected(&aa);
        return report(
            TimingVerdict::Refused,
            format!(
                "too noisy to judge: two sets of sessions against the reference already differ \
                 ({})",
                if found.is_empty() {
                    "omnibus test".to_owned()
                } else {
                    names(&found)
                }
            ),
        );
    }
    if let Some((class, slower, share)) = unseen_shift(reference, control, opts) {
        return report(
            TimingVerdict::Refused,
            format!(
                "too noisy to judge: a shift of {} µs in {class} alone would go unseen: the \
                 test finds a decoy that much {} in {:.0} % of splits of the reference's own \
                 samples ({:.0} % needed)",
                opts.shift_us,
                if slower { "slower" } else { "faster" },
                share * 100.0,
                MIN_POWER * 100.0
            ),
        );
    }

    let (test, passed, _) = timing_family(reference, decoy, &diff);
    let apart = |a: u64, b: u64| a.abs_diff(b) > opts.shift_us;
    // Classes in which the reference alone moves by more than what the test claims to see.
    let wandering: Vec<String> = classes
        .iter()
        .filter(|c| apart(c.control_median_us, c.reference_median_us))
        .map(|c| c.class.clone())
        .collect();
    match passed {
        Some(true) if !wandering.is_empty() => report(
            TimingVerdict::Refused,
            format!(
                "too noisy to claim equality: the reference's own median moves by more than \
                 {} µs between two sets of sessions in {}",
                opts.shift_us,
                names(&wandering)
            ),
        ),
        Some(true) => {
            let far: Vec<String> = classes
                .iter()
                .filter(|c| apart(c.decoy_median_us, c.reference_median_us))
                .map(|c| c.class.clone())
                .collect();
            if !far.is_empty() {
                return report(
                    TimingVerdict::Refused,
                    format!(
                        "not claimed equal: the decoy's median is more than {} µs from the \
                         reference's in {}, though the test of the distributions finds no \
                         difference",
                        opts.shift_us,
                        names(&far)
                    ),
                );
            }
            report(
                TimingVerdict::Passed,
                format!(
                    "no class differs: {} classes, {} samples each; a shift of {shift} µs in \
                     any one class, either way, would have been found (in at least {:.0} % of \
                     splits of the reference's samples), and every median of the control and \
                     the decoy is within {shift} µs of the reference's",
                    classes.len(),
                    classes.iter().map(|c| c.samples).min().unwrap_or(0),
                    MIN_POWER * 100.0,
                    shift = opts.shift_us,
                ),
            )
        }
        Some(false) => {
            let found = rejected(&test);
            // What the verdict rests on: the classes rejected, or all of them when only the
            // omnibus test sees a difference.
            let unsteady = if found.is_empty() {
                !wandering.is_empty()
            } else {
                found.iter().all(|c| wandering.contains(c))
            };
            if unsteady {
                return report(
                    TimingVerdict::Refused,
                    format!(
                        "too noisy to judge: a difference is seen only where the reference's \
                         own median moves by more than {} µs between two sets of sessions ({})",
                        opts.shift_us,
                        names(&wandering)
                    ),
                );
            }
            let worst = classes
                .iter()
                .filter(|c| !wandering.contains(&c.class))
                .filter(|c| found.is_empty() || found.contains(&c.class))
                .max_by_key(|c| c.decoy_median_us.abs_diff(c.reference_median_us));
            let example = worst.map_or_else(String::new, |w| {
                format!(
                    "; largest median difference in {}: reference {} µs, decoy {} µs",
                    w.class, w.reference_median_us, w.decoy_median_us
                )
            });
            report(
                TimingVerdict::Failed,
                format!(
                    "response times differ in {}{example}",
                    if found.is_empty() {
                        "the omnibus test".to_owned()
                    } else {
                        names(&found)
                    }
                ),
            )
        }
        None => report(TimingVerdict::Refused, "no class could be tested".into()),
    }
}

// ---- measuring ----------------------------------------------------------------------------

/// A probe timing can use: one request, then one answer, over TCP or TLS, without waits.
fn usable(p: &Probe) -> bool {
    let excluded = [
        "slow",
        "timeout",
        "class:timeout",
        "class:limits",
        "class:wrong-protocol",
    ];
    let sends = p
        .steps
        .iter()
        .filter(|s| matches!(s, Step::Send(_) | Step::SendBytes(_)))
        .count();
    let receives = p
        .steps
        .iter()
        .filter(|s| matches!(s, Step::Recv(_)))
        .count();
    let others = p
        .steps
        .iter()
        .any(|s| !matches!(s, Step::Send(_) | Step::SendBytes(_) | Step::Recv(_)));
    p.transport != TransportKind::Udp
        && !p.fresh_server
        && sends == 1
        && receives == 1
        && !others
        && matches!(p.steps.last(), Some(Step::Recv(_)))
        && !p.tags.iter().any(|t| excluded.contains(&t.as_str()))
}

/// The probes measured, by route class (the `class:` tag of a probe): the classes with the most
/// probes, at most `probes_per_class` probes of each. Every receive step is shortened: what is
/// measured is the first byte.
pub fn classes_of(probes: &[Probe], opts: &TimingOptions) -> Vec<(String, Vec<Probe>)> {
    let mut by_class: BTreeMap<String, Vec<Probe>> = BTreeMap::new();
    for p in probes.iter().filter(|p| usable(p)) {
        let Some(class) = p.tags.iter().find_map(|t| t.strip_prefix("class:")) else {
            continue;
        };
        let mut p = p.clone();
        for s in &mut p.steps {
            if let Step::Recv(r) = s {
                *r = RecvSpec {
                    until: Until::Idle,
                    idle_ms: 100,
                    timeout_ms: 5000,
                    ..RecvSpec::default()
                };
            }
        }
        by_class.entry(class.to_owned()).or_default().push(p);
    }
    let mut classes: Vec<(String, Vec<Probe>)> = by_class.into_iter().collect();
    classes.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    classes.truncate(opts.max_classes);
    for (_, v) in &mut classes {
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v.truncate(opts.probes_per_class.max(1));
    }
    classes
}

/// A uniformly random permutation of `0..n`.
fn permutation(n: usize, env: &dyn Env) -> Vec<usize> {
    let mut v: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        let r = u64::from_le_bytes(rsh_base::random_array::<8>(env));
        let j = usize::try_from(r % (u64::try_from(i).unwrap_or(0) + 1)).unwrap_or(0);
        v.swap(i, j);
    }
    v
}

/// One exchange: µs from the end of the request to the first byte.
async fn sample(probe: &Probe, target: &TargetDef, env: &Arc<dyn Env>, seq: u64) -> Option<u64> {
    let cfg = RigConfig {
        record_wire: false,
        connect_timeout_ms: 5000,
        ..RigConfig::default()
    };
    let ids = RunIds {
        capture_id: "timing".into(),
        seq,
        rep: 0,
    };
    let run = run_probe(probe, "timing", target, &cfg, env.clone(), &ids).await;
    run.run
        .steps
        .iter()
        .find(|s| s.kind == "recv")
        .and_then(|s| s.response_us)
}

/// The three arms' samples.
pub struct Measured {
    pub reference: Samples,
    pub control: Samples,
    pub decoy: Samples,
}

/// Runs the rounds. `reference` and `decoy` are target definitions whose services lead to the
/// two servers by equivalent paths; the control is `reference` again.
pub async fn measure(
    classes: &[(String, Vec<Probe>)],
    reference: &TargetDef,
    decoy: &TargetDef,
    opts: &TimingOptions,
    env: Arc<dyn Env>,
) -> Measured {
    let mut out = Measured {
        reference: Samples::new(),
        control: Samples::new(),
        decoy: Samples::new(),
    };
    for (class, _) in classes {
        for arm in [&mut out.reference, &mut out.control, &mut out.decoy] {
            arm.insert(class.clone(), Vec::new());
        }
    }
    let mut seq = 0u64;
    for round in 0..opts.warmup.saturating_add(opts.samples) {
        for ci in permutation(classes.len(), env.as_ref()) {
            let Some((class, probes)) = classes.get(ci) else {
                continue;
            };
            let Some(probe) = probes.get(round % probes.len().max(1)) else {
                continue;
            };
            for arm in permutation(3, env.as_ref()) {
                seq += 1;
                let target = if arm == 2 { decoy } else { reference };
                let us = sample(probe, target, &env, seq).await;
                if round < opts.warmup {
                    continue;
                }
                let into = match arm {
                    0 => &mut out.reference,
                    1 => &mut out.control,
                    _ => &mut out.decoy,
                };
                if let (Some(v), Some(us)) = (into.get_mut(class), us) {
                    v.push(us);
                }
            }
        }
    }
    out
}

/// The overhead of the decoy's path: `n` calibration answers (a fixed reply after `delay`)
/// measured as the samples are. The decoy must be in calibration mode.
pub async fn path_floor(
    target: &TargetDef,
    service: &str,
    delay: Duration,
    n: usize,
    env: Arc<dyn Env>,
) -> Option<Duration> {
    let probe = Probe {
        id: "rsh-lab.calibration".into(),
        description: None,
        tags: Vec::new(),
        transport: TransportKind::Tcp,
        service: service.to_owned(),
        steps: vec![
            Step::SendBytes(b"GET / HTTP/1.1\r\nHost: calibration\r\n\r\n".to_vec()),
            Step::Recv(RecvSpec {
                until: Until::Close,
                timeout_ms: 5000,
                ..RecvSpec::default()
            }),
        ],
        file: std::path::PathBuf::new(),
        fresh_server: false,
    };
    let mut samples = Vec::new();
    for i in 0..n {
        if let Some(us) = sample(&probe, target, &env, i as u64).await {
            samples.push(us);
        }
    }
    if samples.len() * 2 < n {
        return None;
    }
    Some(Duration::from_micros(median_u64(&samples)).saturating_sub(delay))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic noise in `0..spread`.
    fn noise(seed: u64, i: u64, spread: u64) -> u64 {
        let mut x = seed
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(i)
            .wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 29;
        x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
        (x ^ (x >> 31)) % spread.max(1)
    }

    fn arm(seed: u64, base: u64, spread: u64, n: u64) -> Samples {
        ["root", "notfound", "static"]
            .iter()
            .enumerate()
            .map(|(c, class)| {
                (
                    (*class).to_owned(),
                    (0..n)
                        .map(|i| base + noise(seed + c as u64 * 101, i, spread))
                        .collect(),
                )
            })
            .collect()
    }

    fn verdict(r: &Samples, c: &Samples, d: &Samples) -> TimingReport {
        judge(r, c, d, &TimingOptions::default())
    }

    #[test]
    fn a_decoy_like_the_reference_passes_and_a_slow_one_fails() {
        let (r, c) = (arm(1, 900, 200, 40), arm(2, 900, 200, 40));
        let same = verdict(&r, &c, &arm(3, 900, 200, 40));
        assert_eq!(same.verdict, TimingVerdict::Passed, "{}", same.reason);
        assert_eq!(same.record().state, CheckState::Passed);

        let slow = verdict(&r, &c, &arm(3, 2400, 200, 40));
        assert_eq!(slow.verdict, TimingVerdict::Failed, "{}", slow.reason);
        assert!(slow.reason.contains("reference"), "{}", slow.reason);
        assert_eq!(slow.record().state, CheckState::Failed);
        assert!(slow.classes.iter().all(|c| c.passed == Some(false)));
    }

    #[test]
    fn a_control_that_differs_refuses_whatever_the_decoy_does() {
        let r = arm(1, 900, 200, 40);
        // The machine slowed down during the run: the control differs from the reference.
        let c = arm(2, 1500, 200, 40);
        for decoy in [arm(3, 900, 200, 40), arm(3, 5000, 200, 40)] {
            let t = verdict(&r, &c, &decoy);
            assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
            assert!(t.reason.contains("too noisy"), "{}", t.reason);
            assert_eq!(t.record().state, CheckState::NotMeasured);
        }
    }

    #[test]
    fn noise_that_hides_the_shift_refuses() {
        // A spread of 40 ms: a 1 ms shift cannot be seen, so neither pass nor fail.
        let (r, c) = (arm(1, 900, 40_000, 40), arm(2, 900, 40_000, 40));
        let t = verdict(&r, &c, &arm(3, 900, 40_000, 40));
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(t.reason.contains("would go unseen"), "{}", t.reason);
    }

    #[test]
    fn a_reference_whose_median_wanders_is_never_a_pass() {
        // Two modes, as on a loaded machine: the share of the fast one differs a little
        // between the arms (no test sees that), and the median jumps from one mode to the
        // other. A shift of the fast mode is still seen.
        let two_modes = |fast: usize| -> Samples {
            let mut v = vec![700; fast];
            v.resize(40, 5000);
            BTreeMap::from([("root".to_owned(), v)])
        };
        let (r, c) = (two_modes(22), two_modes(17));
        let t = verdict(&r, &c, &two_modes(22));
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(t.reason.contains("own median moves"), "{}", t.reason);
        // A difference in a class whose reference is steady is still a failure; one seen only
        // where the reference wanders is not.
        let with_static = |mut s: Samples, us: u64| {
            s.insert("static".to_owned(), vec![us; 40]);
            s
        };
        let slow: Samples = BTreeMap::from([("root".to_owned(), vec![9000; 40])]);
        let t = verdict(&r, &c, &slow);
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        let t = verdict(
            &with_static(r, 800),
            &with_static(c, 800),
            &with_static(two_modes(22), 9000),
        );
        assert_eq!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
        assert!(t.reason.contains("static"), "{}", t.reason);
    }

    /// One class with two modes, as on a loaded machine: `fast` answers of 700 µs, the rest
    /// of 5000 µs.
    fn two_modes(fast: usize) -> Samples {
        let mut v = vec![700; fast];
        v.resize(40, 5000);
        BTreeMap::from([("root".to_owned(), v)])
    }

    #[test]
    fn a_decoy_whose_median_is_far_from_the_references_is_never_a_pass() {
        // No test of the distributions rejects this; the decoy's median is 4.3 ms off.
        let r = two_modes(24);
        let t = verdict(&r, &two_modes(24), &two_modes(14));
        let c = &t.classes[0];
        assert_eq!((c.reference_median_us, c.decoy_median_us), (700, 5000));
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(t.reason.contains("decoy's median"), "{}", t.reason);
    }

    /// Ten classes of uniform noise, `spread` µs wide.
    fn ten_classes(seed: u64, spread: u64) -> Samples {
        (0..10u64)
            .map(|c| {
                (
                    format!("class-{c}"),
                    (0..40)
                        .map(|i| 1000 + noise(seed.wrapping_mul(1009) + c * 101 + 7, i, spread))
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn a_slower_class_is_not_passed_where_the_test_may_miss_it() {
        // One class alone is 1000 µs slower, in noise 2800 µs wide: the test of one class
        // finds that in about 86 of 100 runs, fewer than the 90 a pass claims, so no run may
        // pass.
        let mut passed = Vec::new();
        for seed in 0..60 {
            let mut decoy = ten_classes(3 * seed + 2, 2800);
            for x in decoy.get_mut("class-4").expect("class") {
                *x += 1000;
            }
            let t = verdict(
                &ten_classes(3 * seed, 2800),
                &ten_classes(3 * seed + 1, 2800),
                &decoy,
            );
            if t.verdict == TimingVerdict::Passed {
                passed.push(seed);
            }
        }
        assert!(passed.is_empty(), "passed with a slower class: {passed:?}");
    }

    #[test]
    fn power_is_high_in_quiet_samples_and_low_in_wide_noise() {
        let pool = |spread| -> Vec<u64> { (0..80).map(|i| 1000 + noise(5, i, spread)).collect() };
        let level = 0.05 / 11.0;
        for slower in [true, false] {
            assert!(power(&pool(200), 40, 1000, slower, level, 1) > 0.99);
            assert!(power(&pool(40_000), 40, 1000, slower, level, 1) < 0.1);
        }
        // Nothing to draw from, nothing seen.
        assert!(power(&[], 40, 1000, true, level, 1) < 0.1);
    }

    #[test]
    fn a_difference_found_only_where_the_reference_wanders_is_refused() {
        // The reference's median is 2963 µs in one set of sessions and 1208 µs in the other:
        // a decoy at 606 µs cannot be judged by it.
        let modes = |fast: usize| -> Samples {
            let mut v = vec![1208; fast];
            v.resize(40, 2963);
            BTreeMap::from([("bad-uri".to_owned(), v)])
        };
        let decoy: Samples = BTreeMap::from([("bad-uri".to_owned(), vec![606; 40])]);
        let t = verdict(&modes(18), &modes(23), &decoy);
        let c = &t.classes[0];
        assert_eq!((c.reference_median_us, c.control_median_us), (2963, 1208));
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(t.reason.contains("own median moves"), "{}", t.reason);
        assert_eq!(t.record().state, CheckState::NotMeasured);
    }

    #[test]
    fn too_few_samples_refuse() {
        let t = verdict(
            &arm(1, 900, 200, 8),
            &arm(2, 900, 200, 8),
            &arm(3, 900, 200, 8),
        );
        assert_eq!(t.verdict, TimingVerdict::Refused);
        assert!(t.reason.contains("fewer than 20"), "{}", t.reason);
        assert_eq!(
            verdict(&Samples::new(), &Samples::new(), &Samples::new()).verdict,
            TimingVerdict::Refused
        );
    }

    #[test]
    fn a_shuffle_is_a_permutation() {
        let env = rsh_base::SystemEnv::new();
        for n in [0, 1, 2, 7] {
            let mut p = permutation(n, &env);
            p.sort_unstable();
            assert_eq!(p, (0..n).collect::<Vec<_>>());
        }
    }
}
