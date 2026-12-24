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
//! 2. **Power**: the same test does find a shift of `shift_us` added to the control's samples,
//!    in every class. If it cannot, a pass would only say that nothing was seen.
//!
//! Otherwise the measurement is refused: *not measured*, never passed or failed. A pass is also
//! refused when, in any class, the two medians of the reference itself are more than `shift_us`
//! apart: a test on distributions can accept that, but the run then cannot say that decoy and
//! reference are within that distance of each other.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_profile::{CheckRecord, CheckState};
use serde::{Deserialize, Serialize};

use crate::capture::rig::{RigConfig, RunIds, run_probe};
use crate::corpus::{Probe, RecvSpec, Step, TransportKind, Until};
use crate::differ::{DiffOptions, TimingClass, timing_family};
use crate::stats::{median_u64, quantile_u64};
use crate::target::TargetDef;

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
         and the van Elteren omnibus, family-wise level {}; refused when the control differs \
         from the reference or a {} µs shift would go unseen; at least {} samples per class and \
         arm",
        opts.alpha, opts.shift_us, opts.min_samples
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
    let shifted: Samples = control
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                v.iter().map(|x| x.saturating_add(opts.shift_us)).collect(),
            )
        })
        .collect();
    let (power, _, _) = timing_family(reference, &shifted, &diff);
    let unseen: Vec<String> = power
        .iter()
        .filter(|c| c.passed != Some(false))
        .map(|c| c.class.clone())
        .collect();
    if !unseen.is_empty() {
        return report(
            TimingVerdict::Refused,
            format!(
                "too noisy to judge: a shift of {} µs added to the control would go unseen in \
                 {}",
                opts.shift_us,
                names(&unseen)
            ),
        );
    }

    let (test, passed, _) = timing_family(reference, decoy, &diff);
    // A difference found stands: the level of the test holds whatever the noise. Equality is
    // not claimed when the reference alone moves by more than what the test claims to see.
    let wandering: Vec<String> = classes
        .iter()
        .filter(|c| c.control_median_us.abs_diff(c.reference_median_us) > opts.shift_us)
        .map(|c| c.class.clone())
        .collect();
    if passed == Some(true) && !wandering.is_empty() {
        return report(
            TimingVerdict::Refused,
            format!(
                "too noisy to claim equality: the reference's own median moves by more than \
                 {} µs between two sets of sessions in {}",
                opts.shift_us,
                names(&wandering)
            ),
        );
    }
    match passed {
        Some(true) => report(
            TimingVerdict::Passed,
            format!(
                "no class differs: {} classes, {} samples each, a shift of {} µs would have \
                 been seen",
                classes.len(),
                classes.iter().map(|c| c.samples).min().unwrap_or(0),
                opts.shift_us
            ),
        ),
        Some(false) => {
            let found = rejected(&test);
            let worst = classes
                .iter()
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
        // What is found to differ is still reported as a failure.
        let slow: Samples = BTreeMap::from([("root".to_owned(), vec![9000; 40])]);
        assert_eq!(verdict(&r, &c, &slow).verdict, TimingVerdict::Failed);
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
