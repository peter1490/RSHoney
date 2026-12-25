//! Response times (docs/03 §10, §11): a decoy against the reference, with a control that says
//! whether this machine can judge them at all.
//!
//! Four arms are measured in interleaved rounds, in a random order within each round: the
//! reference, the reference again (its own separate connections), the decoy, and a calibration
//! request to the decoy (a fixed reply after a known delay, by the path of any answer). One
//! sample is the time from the end of a request to the first byte of its answer, on a fresh
//! connection. The reference is timed where its captures were taken. The replica takes the floor
//! of its own path out of the captured times; the floor is what the calibration requests of the
//! warm-up rounds took over their delay, so it is measured as the samples are ([`PathSeen`]).
//!
//! Every exchange counts, also one without a first byte ([`Exchange`]), because those are the
//! slowest ones. A round in which the decoy does not do what both sessions against the reference
//! did (answer, end the connection without an answer, or send nothing) is never passed: it fails
//! the run when the reference did the same both times in every round, or when the decoy differed
//! in clearly more rounds than the reference did from itself (Fisher's exact test), and refuses
//! it otherwise. A round in which the two sessions against the reference differ refuses the run
//! too: its slowest exchanges are then missing from the samples. So does a round in which the
//! reference sent nothing to either session and the decoy did something else, which says more of
//! the reference than of the decoy. A request that neither server ever answers is not timed.
//!
//! The calibration requests of the measured rounds say what the decoy's path did meanwhile, and
//! a decoy is not blamed for that. A verdict is refused when the path lost most of them, and a
//! failure for requests the decoy did not answer also when the path lost about as many. A
//! verdict on times is refused when the floor they show is more than a quarter of `shift_us`
//! from the one the answers were padded by, and when more than [`MAX_UNPADDED`] of the answers
//! of a class were due no later than that floor: those could not be padded, so what the decoy
//! does in such a class says nothing about its bundle. A difference in times counts against the
//! decoy only if it remains with its times moved by any amount up to a quarter of the shift, and
//! also against the reference's times as the path's noise would show them.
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
//!    into two at random, adding the noise of the decoy's path to both, shifting one by
//!    `shift_us` less what the floor was off by, and testing them at the strictest level of the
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

use crate::capture::model::RecvEnd;
use crate::capture::rig::{RigConfig, RunIds, run_probe};
use crate::corpus::{Probe, RecvSpec, Step, TransportKind, Until};
use crate::differ::{DiffOptions, TimingClass, timing_family};
use crate::replica::{CALIBRATION_DELAY, FirstAnswer, Replica};
use crate::stats::{ks_critical_d, ks_distance, median_u64, quantile_u64};
use crate::target::TargetDef;

/// Splits of the power estimate, for each class and direction.
pub const POWER_TRIALS: u32 = 200;
/// Share of them in which a shift must be found for a run to judge at all.
pub const MIN_POWER: f64 = 0.9;
/// The shift the gate asks a pass to have looked for, in µs. A pass that looked only for a
/// larger one says less, and is recorded as incomplete.
pub const DEFAULT_SHIFT_US: u64 = 1000;
/// Longest wait for a connection and for the first byte of an answer, in ms.
const WAIT_MS: u64 = 5000;
/// Fewest calibration requests of the warm-up rounds, from which the floor is taken: more
/// rounds are run than [`TimingOptions::warmup`] says when it takes that.
const MIN_CALIBRATIONS: usize = 64;
/// Largest share of the decoy's answers of one class that may be due sooner than the floor of
/// its path, and so come late by what they could not be padded.
pub const MAX_UNPADDED: f64 = 0.05;
/// Moves of the decoy's times tried on each side before a difference counts against it.
const SHIFT_STEPS: u64 = 25;
/// Quantiles that stand for the noise of the decoy's path.
const NOISE_POINTS: usize = 101;

/// What the floor of the decoy's path may be wrong by without being noticed, in µs.
fn floor_tolerance(shift_us: u64) -> u64 {
    shift_us / 4
}

/// Times of one arm, per class, in µs: of the exchanges that were answered.
pub type Samples = BTreeMap<String, Vec<u64>>;

/// What one exchange came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exchange {
    /// Microseconds from the end of the request to the first byte of the answer.
    Answered(u64),
    /// The server ended the connection before any byte.
    Closed,
    /// No byte in time, or no connection.
    Silent,
}

impl Exchange {
    /// The time of an answered exchange.
    pub fn time(self) -> Option<u64> {
        match self {
            Exchange::Answered(us) => Some(us),
            Exchange::Closed | Exchange::Silent => None,
        }
    }

    /// Whether both did the same, whatever time an answer took.
    fn same_as(self, other: Exchange) -> bool {
        std::mem::discriminant(&self) == std::mem::discriminant(&other)
    }

    fn words(self) -> &'static str {
        match self {
            Exchange::Answered(_) => "answered",
            Exchange::Closed => "ended the connection without an answer",
            Exchange::Silent => "sent nothing",
        }
    }
}

/// What the three arms did in one round, with one probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Round {
    pub reference: Exchange,
    pub control: Exchange,
    pub decoy: Exchange,
}

/// Every round, by route class.
pub type Rounds = BTreeMap<String, Vec<Round>>;

/// The decoy being timed, as far as the measurement steers it. A [`Replica`] is one.
pub trait Paced: Send + Sync {
    /// While on, every request is answered with a fixed reply [`CALIBRATION_DELAY`] after it
    /// came, by the path of any answer.
    fn calibration_mode(&self, on: bool);
    /// Takes `floor` off the latency of every later answer.
    fn pad_less_by(&self, floor: Duration);
    /// The latency asked for, and the floor taken off it, of each answer since the last call.
    fn answered_since(&self) -> Vec<FirstAnswer>;
}

impl Paced for Replica {
    fn calibration_mode(&self, on: bool) {
        self.set_calibrating(on);
    }

    fn pad_less_by(&self, floor: Duration) {
        self.set_floor(floor);
    }

    fn answered_since(&self) -> Vec<FirstAnswer> {
        self.take_first_answers().into_values().collect()
    }
}

/// The decoy's answers of one class for which a latency was asked, and those of them that were
/// due no later than the floor of its path takes: nothing could be padded to that latency.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Padding {
    pub answers: u32,
    pub unpadded: u32,
}

/// What a measurement saw of the decoy's path.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathSeen {
    /// The floor the decoy's answers were padded by, µs: the median of what the calibration
    /// requests of the warm-up rounds took over their delay. None when too few were answered.
    pub floor_us: Option<u64>,
    /// What each calibration request of the measured rounds took over its delay, µs.
    pub rounds_us: Vec<u64>,
    /// Calibration requests of the measured rounds without an answer.
    pub lost: u64,
    /// The padding of the decoy's answers in the measured rounds, by class.
    pub padding: BTreeMap<String, Padding>,
}

/// The floor of the decoy's path as a report keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathTiming {
    /// The floor the answers were padded by, µs.
    pub floor_us: u64,
    /// The median floor the calibration requests of the measured rounds show, µs.
    pub rounds_us: u64,
    /// Interquartile range of those, µs.
    pub iqr_us: u64,
    /// Calibration requests of the measured rounds without an answer.
    pub lost: u64,
}

impl PathSeen {
    fn summary(&self) -> Option<PathTiming> {
        Some(PathTiming {
            floor_us: self.floor_us?,
            rounds_us: median_u64(&self.rounds_us),
            iqr_us: quantile_u64(&self.rounds_us, 0.75)
                .saturating_sub(quantile_u64(&self.rounds_us, 0.25)),
            lost: self.lost,
        })
    }

    /// The noise of the path: [`NOISE_POINTS`] quantiles of what its calibration requests took,
    /// each less their median. Empty without any.
    fn noise(&self) -> Vec<i64> {
        let Some(last) = self.rounds_us.len().checked_sub(1) else {
            return Vec::new();
        };
        let mut sorted = self.rounds_us.clone();
        sorted.sort_unstable();
        let median = signed(median_u64(&sorted));
        (0..NOISE_POINTS)
            .filter_map(|i| sorted.get(last.saturating_mul(i) / (NOISE_POINTS - 1)))
            .map(|&us| signed(us).saturating_sub(median))
            .collect()
    }
}

fn signed(us: u64) -> i64 {
    i64::try_from(us).unwrap_or(i64::MAX)
}

/// `us` moved by `by`, at least 0.
fn moved(us: u64, by: i64) -> u64 {
    us.saturating_add_signed(by)
}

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
            shift_us: DEFAULT_SHIFT_US,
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

/// Exchanges of a class without a first byte, by arm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unanswered {
    pub reference: u32,
    pub control: u32,
    pub decoy: u32,
}

/// One route class.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassTiming {
    pub class: String,
    /// Answered samples of the reference and of the decoy, the fewer of the two.
    pub samples: usize,
    /// Rounds run.
    #[serde(default)]
    pub rounds: usize,
    /// Exchanges that had no first byte.
    #[serde(default)]
    pub unanswered: Unanswered,
    /// Rounds in which the decoy did not do what both sessions against the reference did.
    #[serde(default)]
    pub decoy_differs: u32,
    /// Rounds in which the two sessions against the reference did not do the same, or neither
    /// got anything where the decoy did.
    #[serde(default)]
    pub reference_unsteady: u32,
    /// Answers of the decoy for which the bundle asked a latency, and those of them due no
    /// later than the floor of its path: they could not be padded.
    #[serde(default)]
    pub paced: u32,
    #[serde(default)]
    pub unpadded: u32,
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
    /// The floor of the decoy's path, when it was measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathTiming>,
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
            path: None,
            classes: Vec::new(),
        }
    }

    /// The `timing` record of a measurement. A refusal is not measured, and a pass that looked
    /// only for a shift larger than [`DEFAULT_SHIFT_US`] is incomplete.
    pub fn record(&self) -> CheckRecord {
        let coarse = self.shift_us > DEFAULT_SHIFT_US;
        CheckRecord {
            state: match self.verdict {
                TimingVerdict::Passed if coarse => CheckState::Incomplete,
                TimingVerdict::Passed => CheckState::Passed,
                TimingVerdict::Failed => CheckState::Failed,
                TimingVerdict::Refused => CheckState::NotMeasured,
            },
            value: None,
            detail: match self.verdict {
                TimingVerdict::Refused => format!("refused: {}", self.reason),
                TimingVerdict::Passed if coarse => format!(
                    "only a shift of {} µs was looked for and the gate asks for \
                     {DEFAULT_SHIFT_US} µs: {}",
                    self.shift_us, self.reason
                ),
                _ => self.reason.clone(),
            },
        }
    }
}

fn procedure(opts: &TimingOptions) -> String {
    format!(
        "interleaved rounds of reference, reference again (control), decoy and a calibration \
         request to the decoy (a fixed reply after a known delay) in random order, with a wait \
         of {wait} s for the first byte; the floor of the decoy's path, by which its answers are \
         padded, is what the calibration requests of the warm-up rounds took over their delay; \
         a round in which the decoy does not do what both sessions against the reference do \
         (answer, end without an answer, send nothing) is a failure when the reference and the \
         path lose nothing, or in clearly fewer rounds (Fisher's exact test, one-sided, level \
         {alpha}), and is refused otherwise; a round in which the reference differs from \
         itself, or sends nothing where the decoy does something, refuses; two-sample \
         Kolmogorov-Smirnov per route class (exact), Holm-Bonferroni over the classes and the \
         van Elteren omnibus, family-wise level {alpha}; at least {n} samples per class and \
         arm. Refused when the path loses most calibration requests; when the floor the \
         calibration requests of the measured rounds show is more than {within} µs from the one \
         the answers were padded by; when more than {unpadded:.0} % of the answers of a class \
         are due no later than that floor; when the control differs from the reference; when a \
         shift of {shift} µs in one class alone, either way (less what the floor was off by, \
         and seen through the path's noise), is found in fewer than {power:.0} % of {trials} random \
         splits of the reference's samples at the strictest level of the family; when the two \
         sets of the reference have medians more than {shift} µs apart (for a pass: in any \
         class; for a failure: in every class it rests on); no pass when a decoy median is more \
         than {shift} µs from the reference's; and no failure on times when the difference is \
         gone with the decoy's times moved by up to {within} µs, against the reference's times \
         or against them with the path's noise added",
        alpha = opts.alpha,
        wait = WAIT_MS / 1000,
        n = opts.min_samples,
        shift = opts.shift_us,
        within = floor_tolerance(opts.shift_us),
        unpadded = MAX_UNPADDED * 100.0,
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
/// independent sets of them, as the reference's two sets are. Both sets get the `noise` of the
/// decoy's path added, which is what a shift of the decoy has to be seen through: added to the
/// decoy's side alone, the noise itself would be what the test finds.
fn power(
    pool: &[u64],
    n: usize,
    shift: u64,
    slower: bool,
    noise: &[i64],
    level: f64,
    seed: u64,
) -> f64 {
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
        let mut seen = |x: u64| match noise.len() {
            0 => x,
            len => {
                let at = usize::try_from(next(&mut state) % (len as u64)).unwrap_or(0);
                moved(x, noise.get(at).copied().unwrap_or(0))
            }
        };
        let mut a: Vec<f64> = first.iter().map(|&x| seen(x) as f64).collect();
        let mut b: Vec<f64> = second
            .iter()
            .map(|&x| match slower {
                true => seen(x).saturating_add(shift) as f64,
                false => seen(x).saturating_sub(shift) as f64,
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
    shift: u64,
    noise: &[i64],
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
            let p = power(&pool, r.len(), shift, slower, noise, level, seed);
            if p < MIN_POWER && weakest.as_ref().is_none_or(|w| p < w.2) {
                weakest = Some((class.clone(), slower, p));
            }
        }
    }
    weakest
}

/// The times of the answered exchanges of one arm.
fn times_of(rounds: &Rounds, arm: fn(&Round) -> Exchange) -> Samples {
    rounds
        .iter()
        .map(|(class, r)| {
            (
                class.clone(),
                r.iter().filter_map(|x| arm(x).time()).collect(),
            )
        })
        .collect()
}

/// The chance that `a` of `n1` or more come out, under one rate common to them and to `b` of
/// `n2`: Fisher's exact test, one-sided (the first rate the higher one).
fn fisher_higher(a: u64, n1: u64, b: u64, n2: u64) -> f64 {
    let ln_choose = |n: u64, k: u64| -> f64 {
        (1..=k)
            .map(|i| ((n.saturating_sub(k).saturating_add(i)) as f64 / i as f64).ln())
            .sum()
    };
    let total = n1.saturating_add(n2);
    let successes = a.saturating_add(b);
    let all = ln_choose(total, n1);
    (a..=successes.min(n1))
        .filter(|&x| n1.saturating_sub(x) <= total.saturating_sub(successes))
        .map(|x| {
            let rest = ln_choose(total.saturating_sub(successes), n1.saturating_sub(x));
            (ln_choose(successes, x) + rest - all).exp()
        })
        .sum::<f64>()
        .min(1.0)
}

/// What the arms did without answering: the counts of one class.
fn count_losses(rounds: &[Round]) -> (Unanswered, u32, u32) {
    let mut lost = Unanswered::default();
    let (mut differs, mut unsteady) = (0u32, 0u32);
    for r in rounds {
        for (n, x) in [
            (&mut lost.reference, r.reference),
            (&mut lost.control, r.control),
            (&mut lost.decoy, r.decoy),
        ] {
            if x.time().is_none() {
                *n = n.saturating_add(1);
            }
        }
        if reference_unsteady(r) {
            unsteady = unsteady.saturating_add(1);
        } else if !r.reference.same_as(r.decoy) {
            differs = differs.saturating_add(1);
        }
    }
    (lost, differs, unsteady)
}

/// Whether the reference's side of a round cannot be judged by: its two sessions did not do
/// the same, or neither got anything where the decoy got something. A server that is silent to
/// both may be down; a connection it ends is something it does.
fn reference_unsteady(r: &Round) -> bool {
    !r.reference.same_as(r.control)
        || (r.reference == Exchange::Silent && r.decoy != Exchange::Silent)
}

/// What the decoy did in place of what both sessions against the reference did, the most
/// frequent first.
fn differences(rounds: &Rounds) -> String {
    let mut found: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
    for (class, r) in rounds {
        for x in r {
            if !reference_unsteady(x) && !x.reference.same_as(x.decoy) {
                let key = (class.as_str(), x.reference.words(), x.decoy.words());
                *found.entry(key).or_default() += 1;
            }
        }
    }
    let mut found: Vec<_> = found.into_iter().collect();
    found.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let more = found.len().saturating_sub(3);
    let mut shown: Vec<String> = found
        .iter()
        .take(3)
        .map(|((class, reference, decoy), n)| {
            format!("{class}: the reference {reference}, the decoy {decoy}, {n} round(s)")
        })
        .collect();
    if more > 0 {
        shown.push(format!("and {more} more kind(s)"));
    }
    shown.join("; ")
}

/// The reference's times as a decoy that is as fast would show them through a path with this
/// noise: for each class as many values as it has, spread evenly over every sum of one of its
/// times and one of the noise.
fn through_path(reference: &Samples, noise: &[i64]) -> Samples {
    reference
        .iter()
        .map(|(class, times)| {
            let mut all: Vec<u64> = times
                .iter()
                .flat_map(|&t| noise.iter().map(move |&e| moved(t, e)))
                .collect();
            all.sort_unstable();
            let n = times.len();
            let spread = (0..n)
                .filter_map(|i| all.get((i * 2 + 1) * all.len() / (n * 2)))
                .copied()
                .collect();
            (class.clone(), spread)
        })
        .collect()
}

/// The move of the decoy's times, at most `within` µs either way, with which the difference to
/// the reference is gone, and whether that takes the noise of its path added to the reference's
/// times: then the difference is not the decoy's to answer for.
fn excused(
    reference: &Samples,
    decoy: &Samples,
    noise: &[i64],
    within: u64,
    opts: &DiffOptions,
) -> Option<(i64, bool)> {
    let through = (!noise.is_empty()).then(|| through_path(reference, noise));
    let step = (within / SHIFT_STEPS).max(1);
    // From no move outwards.
    for k in 0..=within.div_ceil(step) {
        let by = signed(k.saturating_mul(step).min(within));
        for by in [by, -by] {
            let shifted: Samples = decoy
                .iter()
                .map(|(class, v)| (class.clone(), v.iter().map(|&t| moved(t, by)).collect()))
                .collect();
            let same = |base: &Samples| timing_family(base, &shifted, opts).1 == Some(true);
            if same(reference) {
                return Some((by, false));
            }
            if through.as_ref().is_some_and(same) {
                return Some((by, true));
            }
        }
    }
    None
}

/// Judges the rounds, with what was seen of the decoy's path when it was watched. Pure: every
/// condition of a verdict is here.
pub fn judge(rounds: &Rounds, path: Option<&PathSeen>, opts: &TimingOptions) -> TimingReport {
    if path.is_some_and(|p| p.floor_us.is_none()) {
        return TimingReport::refused(
            opts,
            "no calibration answer through the decoy's path in the warm-up rounds",
        );
    }
    if rounds.values().all(Vec::is_empty) {
        return TimingReport::refused(opts, "no route class was measured");
    }
    let path_report = path.and_then(PathSeen::summary);
    let mut reference = times_of(rounds, |r| r.reference);
    let mut control = times_of(rounds, |r| r.control);
    let decoy = times_of(rounds, |r| r.decoy);
    let none = Vec::new();
    let mut classes: Vec<ClassTiming> = rounds
        .iter()
        .map(|(class, all)| {
            let r = reference.get(class).unwrap_or(&none);
            let c = control.get(class).unwrap_or(&none);
            let d = decoy.get(class).unwrap_or(&none);
            let (unanswered, decoy_differs, reference_unsteady) = count_losses(all);
            let padding = path
                .and_then(|p| p.padding.get(class))
                .copied()
                .unwrap_or_default();
            ClassTiming {
                class: class.clone(),
                samples: r.len().min(d.len()),
                rounds: all.len(),
                unanswered,
                decoy_differs,
                reference_unsteady,
                paced: padding.answers,
                unpadded: padding.unpadded,
                reference_median_us: median_u64(r),
                control_median_us: median_u64(c),
                decoy_median_us: median_u64(d),
                profile_median_us: None,
                reference_iqr_us: quantile_u64(r, 0.75).saturating_sub(quantile_u64(r, 0.25)),
                p_adjusted: None,
                passed: None,
            }
        })
        .collect();
    let report = |verdict, reason: String, classes: &[ClassTiming]| TimingReport {
        verdict,
        reason,
        procedure: procedure(opts),
        shift_us: opts.shift_us,
        alpha: opts.alpha,
        path: path_report,
        classes: classes.to_vec(),
    };

    // A path that broke: nothing that was seen through it is the decoy's doing.
    if let Some(p) = path
        && (p.rounds_us.len() as u64) < p.lost.max(1)
    {
        return report(
            TimingVerdict::Refused,
            format!(
                "the decoy's path broke during the run: {} of its calibration requests had no \
                 answer and {} had one, so what was seen through it says nothing",
                p.lost,
                p.rounds_us.len()
            ),
            &classes,
        );
    }

    // Exchanges without an answer first: they are what the samples below leave out.
    let total: u64 = rounds.values().map(|r| r.len() as u64).sum();
    let differs: u64 = classes.iter().map(|c| u64::from(c.decoy_differs)).sum();
    let unsteady: u64 = classes
        .iter()
        .map(|c| u64::from(c.reference_unsteady))
        .sum();
    if differs > 0 {
        let said = format!(
            "in {differs} of {total} rounds the decoy did not do what both sessions against \
             the reference did ({})",
            differences(rounds)
        );
        // What the path loses of calibration requests, one a round, it may of the decoy's.
        let lost = path.map_or(0, |p| p.lost);
        if lost > 0 && fisher_higher(differs, total, lost, total) > opts.alpha {
            return report(
                TimingVerdict::Refused,
                format!(
                    "{said}, but the decoy's path left {lost} of {total} calibration requests \
                     unanswered too: not judged"
                ),
                &classes,
            );
        }
        if unsteady == 0 {
            return report(TimingVerdict::Failed, said, &classes);
        }
        // Two reference sessions can each differ: twice the chances of the decoy.
        if fisher_higher(differs, total, unsteady, total.saturating_mul(2)) <= opts.alpha {
            return report(
                TimingVerdict::Failed,
                format!("{said}; the reference was not steady in {unsteady}, clearly fewer"),
                &classes,
            );
        }
        return report(
            TimingVerdict::Refused,
            format!("{said}, but the reference was not steady in {unsteady}: not judged"),
            &classes,
        );
    }
    if unsteady > 0 {
        let at: Vec<String> = classes
            .iter()
            .filter(|c| c.reference_unsteady > 0)
            .map(|c| c.class.clone())
            .collect();
        return report(
            TimingVerdict::Refused,
            format!(
                "too noisy to judge: the reference did not do the same in both sessions, or sent \
                 nothing where the decoy did something, in {unsteady} of {total} rounds: {}",
                names(&at)
            ),
            &classes,
        );
    }

    // A class in which no arm was ever answered has nothing to time: the three agree.
    let unheard: Vec<String> = classes
        .iter()
        .filter(|c| c.samples == 0 && c.rounds > 0)
        .filter(|c| c.unanswered.reference as usize == c.rounds)
        .map(|c| c.class.clone())
        .collect();
    for class in &unheard {
        reference.remove(class);
        control.remove(class);
    }
    if reference.is_empty() {
        return report(
            TimingVerdict::Refused,
            "no request was answered by either server".into(),
            &classes,
        );
    }
    for (class, r) in &reference {
        let n = [
            r.len(),
            control.get(class).map_or(0, Vec::len),
            decoy.get(class).map_or(0, Vec::len),
        ]
        .into_iter()
        .min()
        .unwrap_or(0);
        if n < opts.min_samples {
            return report(
                TimingVerdict::Refused,
                format!(
                    "class {class} has {n} answered samples in an arm, fewer than {}",
                    opts.min_samples
                ),
                &classes,
            );
        }
    }
    // What the decoy's path must have done for any verdict on times.
    let within = floor_tolerance(opts.shift_us);
    let mut off_by = 0;
    let mut noise = Vec::new();
    if let (Some(p), Some(seen)) = (path, path_report) {
        off_by = seen.rounds_us.abs_diff(seen.floor_us);
        if off_by > within {
            return report(
                TimingVerdict::Refused,
                format!(
                    "too noisy to judge: the floor of the decoy's path was {} µs in the warm-up \
                     rounds, by which its answers were padded, and {} µs in the measured ones, \
                     more than {within} µs apart",
                    seen.floor_us, seen.rounds_us
                ),
                &classes,
            );
        }
        let unpadded: Vec<&ClassTiming> = classes
            .iter()
            .filter(|c| f64::from(c.unpadded) > f64::from(c.paced) * MAX_UNPADDED)
            .collect();
        if let Some(c) = unpadded.first() {
            return report(
                TimingVerdict::Refused,
                format!(
                    "the floor of the decoy's path ({} µs) is not below the latency the bundle \
                     asks in {} of {} answers of class {} ({} class(es) like it): those could \
                     not be padded, so their times are the path's and not the bundle's",
                    seen.floor_us,
                    c.unpadded,
                    c.paced,
                    c.class,
                    unpadded.len()
                ),
                &classes,
            );
        }
        noise = p.noise();
    }

    let tested: Samples = decoy
        .iter()
        .filter(|(class, _)| reference.contains_key(*class))
        .map(|(class, v)| (class.clone(), v.clone()))
        .collect();
    let diff = diff_options(opts);
    let (test, passed, _) = timing_family(&reference, &tested, &diff);
    for c in &mut classes {
        if let Some(t) = test.iter().find(|t| t.class == c.class) {
            c.p_adjusted = t.p_adjusted;
            c.passed = t.passed;
        }
    }

    let (aa, aa_passed, _) = timing_family(&reference, &control, &diff);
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
            &classes,
        );
    }
    // A decoy off by the shift shows at least this much of it through a floor that was off.
    let shift = opts.shift_us.saturating_sub(off_by);
    let unseen = unseen_shift(&reference, &control, shift, &noise, opts);
    if let Some((class, slower, share)) = unseen {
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
            &classes,
        );
    }

    let apart = |a: u64, b: u64| a.abs_diff(b) > opts.shift_us;
    // The classes that are timed.
    let timed: Vec<&ClassTiming> = classes
        .iter()
        .filter(|c| reference.contains_key(&c.class))
        .collect();
    // Classes in which the reference alone moves by more than what the test claims to see.
    let wandering: Vec<String> = timed
        .iter()
        .filter(|c| apart(c.control_median_us, c.reference_median_us))
        .map(|c| c.class.clone())
        .collect();
    let untimed = match unheard.len() {
        0 => String::new(),
        n => format!(
            "; {n} class(es) that neither server answers are not timed ({})",
            names(&unheard)
        ),
    };
    match passed {
        Some(true) if !wandering.is_empty() => report(
            TimingVerdict::Refused,
            format!(
                "too noisy to claim equality: the reference's own median moves by more than \
                 {} µs between two sets of sessions in {}",
                opts.shift_us,
                names(&wandering)
            ),
            &classes,
        ),
        Some(true) => {
            let far: Vec<String> = timed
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
                    &classes,
                );
            }
            report(
                TimingVerdict::Passed,
                format!(
                    "no class differs: {} classes, {} samples each; a shift of {shift} µs in \
                     any one class, either way, would have been found (in at least {:.0} % of \
                     splits of the reference's samples), and every median of the control and \
                     the decoy is within {shift} µs of the reference's{floor}{untimed}",
                    timed.len(),
                    timed.iter().map(|c| c.samples).min().unwrap_or(0),
                    MIN_POWER * 100.0,
                    shift = opts.shift_us,
                    floor = path_report.map_or_else(String::new, |p| format!(
                        "; the floor of the decoy's path was {} µs in the warm-up rounds and {} \
                         µs in the measured ones",
                        p.floor_us, p.rounds_us
                    )),
                ),
                &classes,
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
                    &classes,
                );
            }
            if let Some((by, with_noise)) = excused(&reference, &tested, &noise, within, &diff) {
                let seen = if found.is_empty() {
                    "the omnibus test".to_owned()
                } else {
                    names(&found)
                };
                let how = if with_noise {
                    " and the noise of its path added to the reference's"
                } else {
                    ""
                };
                return report(
                    TimingVerdict::Refused,
                    format!(
                        "not blamed on the decoy: the difference ({seen}) is gone with its times \
                         moved by {by} µs{how}; its floor may be wrong by {within} µs"
                    ),
                    &classes,
                );
            }
            let worst = timed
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
                &classes,
            )
        }
        None => report(
            TimingVerdict::Refused,
            "no class could be tested".into(),
            &classes,
        ),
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
                    timeout_ms: WAIT_MS,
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

/// One exchange.
async fn sample(probe: &Probe, target: &TargetDef, env: &Arc<dyn Env>, seq: u64) -> Exchange {
    let cfg = RigConfig {
        record_wire: false,
        connect_timeout_ms: WAIT_MS,
        ..RigConfig::default()
    };
    let ids = RunIds {
        capture_id: "timing".into(),
        seq,
        rep: 0,
    };
    let run = run_probe(probe, "timing", target, &cfg, env.clone(), &ids).await;
    let Some(step) = run.run.steps.iter().find(|s| s.kind == "recv") else {
        return Exchange::Silent;
    };
    match (step.response_us, step.end) {
        (Some(us), _) => Exchange::Answered(us),
        (None, Some(RecvEnd::Eof | RecvEnd::Reset)) => Exchange::Closed,
        (None, _) => Exchange::Silent,
    }
}

/// The calibration request: a decoy in calibration mode answers it with a fixed reply after
/// [`CALIBRATION_DELAY`].
fn calibration_probe() -> Probe {
    Probe {
        id: "rsh-lab.calibration".into(),
        description: None,
        tags: Vec::new(),
        transport: TransportKind::Tcp,
        service: "http".to_owned(),
        steps: vec![
            Step::SendBytes(b"GET / HTTP/1.1\r\nHost: calibration\r\n\r\n".to_vec()),
            Step::Recv(RecvSpec {
                until: Until::Close,
                timeout_ms: WAIT_MS,
                ..RecvSpec::default()
            }),
        ],
        file: std::path::PathBuf::new(),
        fresh_server: false,
    }
}

/// What a calibration request took over its delay, µs.
fn over_delay(x: Exchange) -> Option<u64> {
    let delay = u64::try_from(CALIBRATION_DELAY.as_micros()).unwrap_or(u64::MAX);
    x.time().map(|us| us.saturating_sub(delay))
}

/// Runs the rounds. `reference` and `decoy` are target definitions whose services lead to the
/// two servers; the control is `reference` again. With `paced`, every round also sends the
/// decoy's "http" service a calibration request: the floor is taken from those of the warm-up
/// rounds and given to the decoy, and what was seen of its path comes back with the rounds.
/// Without it (too few calibration answers) nothing is measured.
pub async fn measure(
    classes: &[(String, Vec<Probe>)],
    reference: &TargetDef,
    decoy: &TargetDef,
    paced: Option<&dyn Paced>,
    opts: &TimingOptions,
    env: Arc<dyn Env>,
) -> (Rounds, Option<PathSeen>) {
    let mut out: Rounds = classes
        .iter()
        .map(|(class, _)| (class.clone(), Vec::new()))
        .collect();
    let calibration = calibration_probe();
    let (arms, warmup) = match paced {
        Some(_) => {
            let rounds = MIN_CALIBRATIONS.div_ceil(classes.len().max(1));
            (4, opts.warmup.max(rounds))
        }
        None => (3, opts.warmup),
    };
    let mut path = PathSeen::default();
    let mut warm = Vec::new();
    let mut seq = 0u64;
    for round in 0..warmup.saturating_add(opts.samples) {
        let measured = round >= warmup;
        if round == warmup
            && let Some(p) = paced
        {
            let asked = warmup.saturating_mul(classes.len()).max(1);
            path.floor_us = (warm.len().saturating_mul(2) >= asked).then(|| median_u64(&warm));
            match path.floor_us {
                Some(floor) => p.pad_less_by(Duration::from_micros(floor)),
                None => break,
            }
        }
        for ci in permutation(classes.len(), env.as_ref()) {
            let Some((class, probes)) = classes.get(ci) else {
                continue;
            };
            let Some(probe) = probes.get(round % probes.len().max(1)) else {
                continue;
            };
            let mut seen = [Exchange::Silent; 4];
            for arm in permutation(arms, env.as_ref()) {
                seq += 1;
                let got = match (arm, paced) {
                    (2, Some(p)) => {
                        // What was answered before is not of this sample.
                        p.answered_since();
                        let got = sample(probe, decoy, &env, seq).await;
                        let answers = p.answered_since();
                        if measured {
                            let padding = path.padding.entry(class.clone()).or_default();
                            for a in answers {
                                padding.answers = padding.answers.saturating_add(1);
                                if a.delay_us <= a.floor_us {
                                    padding.unpadded = padding.unpadded.saturating_add(1);
                                }
                            }
                        }
                        got
                    }
                    (2, None) => sample(probe, decoy, &env, seq).await,
                    (3, Some(p)) => {
                        p.calibration_mode(true);
                        let got = sample(&calibration, decoy, &env, seq).await;
                        p.calibration_mode(false);
                        got
                    }
                    _ => sample(probe, reference, &env, seq).await,
                };
                if let Some(slot) = seen.get_mut(arm) {
                    *slot = got;
                }
            }
            let [reference, control, decoy, calibrated] = seen;
            if paced.is_some() {
                match over_delay(calibrated) {
                    Some(us) if measured => path.rounds_us.push(us),
                    Some(us) => warm.push(us),
                    None if measured => path.lost = path.lost.saturating_add(1),
                    None => {}
                }
            }
            if measured && let Some(v) = out.get_mut(class) {
                v.push(Round {
                    reference,
                    control,
                    decoy,
                });
            }
        }
    }
    (out, paced.map(|_| path))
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

    /// Rounds in which every exchange was answered, with the times of three arms.
    fn rounds(r: &Samples, c: &Samples, d: &Samples) -> Rounds {
        r.iter()
            .map(|(class, times)| {
                let rounds = times
                    .iter()
                    .zip(c.get(class).into_iter().flatten())
                    .zip(d.get(class).into_iter().flatten())
                    .map(|((r, c), d)| Round {
                        reference: Exchange::Answered(*r),
                        control: Exchange::Answered(*c),
                        decoy: Exchange::Answered(*d),
                    })
                    .collect();
                (class.clone(), rounds)
            })
            .collect()
    }

    fn verdict(r: &Samples, c: &Samples, d: &Samples) -> TimingReport {
        judge(&rounds(r, c, d), None, &TimingOptions::default())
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
            assert!(power(&pool(200), 40, 1000, slower, &[], level, 1) > 0.99);
            assert!(power(&pool(40_000), 40, 1000, slower, &[], level, 1) < 0.1);
            // The noise of the decoy's path hides what quiet samples would show.
            let noise: Vec<i64> = (-20..=20).map(|k| k * 1000).collect();
            let later: Vec<u64> = pool(200).iter().map(|x| x + 30_000).collect();
            assert!(power(&later, 40, 1000, slower, &[], level, 1) > 0.99);
            assert!(power(&later, 40, 1000, slower, &noise, level, 1) < 0.1);
        }
        // Nothing to draw from, nothing seen.
        assert!(power(&[], 40, 1000, true, &[], level, 1) < 0.1);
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

    /// A path with a floor of 200 µs in the warm-up rounds, whose calibration requests in the
    /// 120 measured rounds took `floor` µs and, at most, `spread` µs more.
    fn path(floor: u64, spread: u64) -> PathSeen {
        PathSeen {
            floor_us: Some(200),
            rounds_us: (0..120).map(|i| floor + noise(77, i, spread)).collect(),
            lost: 0,
            padding: ["root", "notfound", "static"]
                .iter()
                .map(|c| {
                    let all = Padding {
                        answers: 40,
                        unpadded: 0,
                    };
                    ((*c).to_owned(), all)
                })
                .collect(),
        }
    }

    fn on_path(decoy: u64, path: &PathSeen) -> TimingReport {
        let (r, c) = (arm(1, 900, 200, 40), arm(2, 900, 200, 40));
        let rounds = rounds(&r, &c, &arm(3, decoy, 200, 40));
        judge(&rounds, Some(path), &TimingOptions::default())
    }

    #[test]
    fn a_floor_that_moved_refuses_a_verdict_on_times() {
        // A quarter of the shift is the most the floor may be off: 250 µs.
        for (seen, ideal, slow) in [
            (450, TimingVerdict::Passed, TimingVerdict::Failed),
            (451, TimingVerdict::Refused, TimingVerdict::Refused),
            (0, TimingVerdict::Passed, TimingVerdict::Failed),
            (2000, TimingVerdict::Refused, TimingVerdict::Refused),
        ] {
            for (decoy, verdict) in [(900, ideal), (2400, slow)] {
                let t = on_path(decoy, &path(seen, 1));
                assert_eq!(t.verdict, verdict, "{seen}, {decoy}: {}", t.reason);
                let said = t.path.expect("path");
                assert_eq!((said.floor_us, said.rounds_us), (200, seen));
                if verdict == TimingVerdict::Refused {
                    assert!(t.reason.contains("floor"), "{}", t.reason);
                    assert_eq!(t.record().state, CheckState::NotMeasured);
                }
            }
        }
    }

    #[test]
    fn a_path_that_loses_calibration_requests_is_not_the_decoys_fault() {
        // Unanswered requests of the decoy are no matter of times: the floor does not excuse
        // them.
        let (r, c) = (arm(1, 900, 200, 40), arm(2, 900, 200, 40));
        let mut lost = rounds(&r, &c, &arm(3, 900, 200, 40));
        for x in lost.get_mut("root").expect("root").iter_mut().take(3) {
            x.decoy = Exchange::Silent;
        }
        let opts = TimingOptions::default();
        let t = judge(&lost, Some(&path(3000, 1)), &opts);
        assert_eq!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
        // Unless the path loses requests too.
        let mut p = path(200, 1);
        (p.lost, p.rounds_us) = (3, vec![200; 117]);
        let t = judge(&lost, Some(&p), &opts);
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(
            t.reason.contains("3 of 120 calibration requests"),
            "{}",
            t.reason
        );
        // Or gives none at all any more: then it broke.
        for answered in [0, 40] {
            (p.lost, p.rounds_us) = (120 - answered, vec![200; answered as usize]);
            let t = judge(&lost, Some(&p), &opts);
            assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
            assert!(t.reason.contains("broke"), "{}", t.reason);
        }
        p.floor_us = None;
        let t = judge(&lost, Some(&p), &opts);
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(t.reason.contains("warm-up"), "{}", t.reason);
    }

    #[test]
    fn answers_that_could_not_be_padded_refuse() {
        // 2 of 40 answers due sooner than the floor are 5 %, 3 are more.
        for (unpadded, verdict) in [
            (2, TimingVerdict::Passed),
            (3, TimingVerdict::Refused),
            (40, TimingVerdict::Refused),
        ] {
            let mut p = path(200, 1);
            p.padding.get_mut("notfound").expect("class").unpadded = unpadded;
            for (decoy, expected) in [(900, verdict), (2400, TimingVerdict::Refused)] {
                let t = on_path(decoy, &p);
                if unpadded > 2 {
                    assert_eq!(t.verdict, expected, "{unpadded}: {}", t.reason);
                    assert!(t.reason.contains("class notfound"), "{}", t.reason);
                    assert_eq!(t.record().state, CheckState::NotMeasured);
                } else if decoy == 900 {
                    assert_eq!(t.verdict, expected, "{unpadded}: {}", t.reason);
                }
                let c = t.classes.iter().find(|c| c.class == "notfound");
                assert_eq!(c.map(|c| (c.paced, c.unpadded)), Some((40, unpadded)));
            }
        }
    }

    #[test]
    fn a_difference_the_floor_may_account_for_is_not_the_decoys() {
        // Times 200 µs wide: a move of 220 µs is found by the test, and is within what the
        // floor may be wrong by (250 µs). One of 400 µs is not.
        for (decoy, verdict) in [
            (1120, TimingVerdict::Refused),
            (680, TimingVerdict::Refused),
            (1300, TimingVerdict::Failed),
            (500, TimingVerdict::Failed),
        ] {
            let t = on_path(decoy, &path(200, 1));
            assert_eq!(t.verdict, verdict, "{decoy}: {}", t.reason);
            assert!(t.classes.iter().all(|c| c.passed == Some(false)), "{t:?}");
            if verdict == TimingVerdict::Refused {
                assert!(t.reason.contains("not blamed"), "{}", t.reason);
            }
        }
    }

    #[test]
    fn what_the_noise_of_the_path_adds_is_not_the_decoys() {
        // A decoy as fast as the product, seen through a path that adds up to 3 ms to some
        // answers: a test of its times against the reference's finds them wider, which the
        // calibration requests of the same rounds show of the path too.
        let noisy = |i: u64| {
            if i.is_multiple_of(2) {
                0
            } else {
                noise(99, i, 3000)
            }
        };
        let (r, c) = (arm(1, 900, 200, 40), arm(2, 900, 200, 40));
        let mut decoy = arm(3, 900, 200, 40);
        for v in decoy.values_mut() {
            for (i, x) in v.iter_mut().enumerate() {
                *x += noisy(i as u64);
            }
        }
        let mut p = path(200, 1);
        p.rounds_us = (0..120).map(|i| 200 + noisy(i)).collect();
        // The floor was the median of what the path does, as in the measured rounds.
        p.floor_us = Some(median_u64(&p.rounds_us));
        let t = judge(&rounds(&r, &c, &decoy), Some(&p), &TimingOptions::default());
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        // Without the path, the same times are a failure.
        let t = verdict(&r, &c, &decoy);
        assert_eq!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
        // A path's noise does not excuse a decoy that answers in one time where the product
        // does not.
        let spread = |seed| arm(seed, 900, 2000, 40);
        let constant: Samples = ["root", "notfound", "static"]
            .iter()
            .map(|c| ((*c).to_owned(), vec![1900; 40]))
            .collect();
        let t = judge(
            &rounds(&spread(1), &spread(2), &constant),
            Some(&path(200, 100)),
            &TimingOptions::default(),
        );
        assert_eq!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
    }

    /// Passing rounds of three classes, then `change` applied to the `i`-th round of `root`.
    fn with_losses(change: impl Fn(usize, &mut Round)) -> TimingReport {
        let mut all = rounds(
            &arm(1, 900, 200, 40),
            &arm(2, 900, 200, 40),
            &arm(3, 900, 200, 40),
        );
        for (i, r) in all.get_mut("root").expect("root").iter_mut().enumerate() {
            change(i, r);
        }
        judge(&all, None, &TimingOptions::default())
    }

    #[test]
    fn what_the_decoy_leaves_unanswered_is_never_dropped() {
        // 30, 22 and 20 of 40 answered: more than the 20 a verdict needs.
        for lost in [1, 10, 18, 20] {
            for none in [Exchange::Silent, Exchange::Closed] {
                let t = with_losses(|i, r| {
                    if i < lost {
                        r.decoy = none;
                    }
                });
                assert_eq!(t.verdict, TimingVerdict::Failed, "{lost}: {}", t.reason);
                assert!(
                    t.reason.contains(&format!("in {lost} of 120 rounds")),
                    "{}",
                    t.reason
                );
                let c = t.classes.iter().find(|c| c.class == "root").expect("root");
                assert_eq!(
                    (c.unanswered.decoy, c.decoy_differs, c.rounds),
                    (lost as u32, lost as u32, 40)
                );
            }
        }
        // An answer where the reference gives none is no likeness either.
        let t = with_losses(|i, r| {
            if i == 0 {
                (r.reference, r.control) = (Exchange::Closed, Exchange::Closed);
            }
        });
        assert_eq!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
        // The same silence, but not the same kind of it.
        let t = with_losses(|i, r| {
            if i == 0 {
                (r.reference, r.control) = (Exchange::Closed, Exchange::Closed);
                r.decoy = Exchange::Silent;
            }
        });
        assert_eq!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
    }

    #[test]
    fn a_reference_that_is_not_the_same_twice_refuses_unless_the_decoy_is_far_worse() {
        // Only the reference lost something.
        let t = with_losses(|i, r| {
            if i == 0 {
                r.control = Exchange::Silent;
            }
        });
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(t.reason.contains("did not do the same"), "{}", t.reason);
        // Both lose about alike.
        let t = with_losses(|i, r| match i {
            0 | 1 => r.control = Exchange::Silent,
            2 | 3 => r.decoy = Exchange::Silent,
            _ => {}
        });
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(t.reason.contains("not judged"), "{}", t.reason);
        // The reference goes down in the middle of the run: both its sessions get nothing, the
        // decoy answers. That is no failure of the decoy.
        let t = with_losses(|i, r| {
            if i >= 20 {
                (r.reference, r.control) = (Exchange::Silent, Exchange::Silent);
            }
        });
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(t.reason.contains("sent nothing where"), "{}", t.reason);
        // The decoy loses many more than the reference.
        let t = with_losses(|i, r| match i {
            0 => r.control = Exchange::Silent,
            1..=30 => r.decoy = Exchange::Silent,
            _ => {}
        });
        assert_eq!(t.verdict, TimingVerdict::Failed, "{}", t.reason);
        assert!(t.reason.contains("clearly fewer"), "{}", t.reason);
    }

    #[test]
    fn what_no_server_answers_is_not_timed() {
        // Every request of one class is closed by all three, as by a product that drops it.
        let mut all = rounds(
            &arm(1, 900, 200, 40),
            &arm(2, 900, 200, 40),
            &arm(3, 900, 200, 40),
        );
        let dropped = Round {
            reference: Exchange::Closed,
            control: Exchange::Closed,
            decoy: Exchange::Closed,
        };
        all.insert("dropped".to_owned(), vec![dropped; 40]);
        let t = judge(&all, None, &TimingOptions::default());
        assert_eq!(t.verdict, TimingVerdict::Passed, "{}", t.reason);
        assert!(t.reason.contains("not timed (dropped)"), "{}", t.reason);
        let c = t
            .classes
            .iter()
            .find(|c| c.class == "dropped")
            .expect("class");
        assert_eq!((c.samples, c.passed, c.unanswered.decoy), (0, None, 40));
        // Nothing answered anywhere.
        let all = Rounds::from([("dropped".to_owned(), vec![dropped; 40])]);
        let t = judge(&all, None, &TimingOptions::default());
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(t.reason.contains("by either server"), "{}", t.reason);
    }

    #[test]
    fn fishers_exact_test_is_one_sided() {
        // 17 of the 70 tables with these margins have three or four on the first side.
        assert!((fisher_higher(3, 4, 1, 4) - 17.0 / 70.0).abs() < 1e-9);
        assert!((fisher_higher(0, 40, 5, 80) - 1.0).abs() < 1e-9);
        assert!(fisher_higher(30, 120, 1, 240) < 1e-9);
        assert!(fisher_higher(1, 120, 0, 240) > 0.3);
    }

    #[test]
    fn a_floor_that_was_off_asks_the_test_to_see_a_smaller_shift() {
        // Uniform noise 2400 µs wide: 1000 µs would be seen, 760 µs not.
        let (r, c) = (arm(1, 900, 2400, 40), arm(2, 900, 2400, 40));
        let rounds = rounds(&r, &c, &arm(3, 900, 2400, 40));
        let opts = TimingOptions::default();
        let t = judge(&rounds, Some(&path(200, 1)), &opts);
        assert_eq!(t.verdict, TimingVerdict::Passed, "{}", t.reason);
        let t = judge(&rounds, Some(&path(440, 1)), &opts);
        assert_eq!(t.verdict, TimingVerdict::Refused, "{}", t.reason);
        assert!(t.reason.contains("would go unseen"), "{}", t.reason);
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
