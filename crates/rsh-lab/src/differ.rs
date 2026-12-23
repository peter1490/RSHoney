//! Differential comparison of a candidate against the reference model (docs/03 §10).
//!
//! Every candidate response is segmented like the reference, matched against the reference
//! templates, and every field value is checked against what the reference's generator must
//! produce: same date style and current time, same alphabet, length, structure and randomness,
//! the candidate's own persona fact, the candidate's own request values, the real body length.
//! Timing is compared per route class with a two-sample Kolmogorov–Smirnov test.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::analysis::classify::sources;
use crate::analysis::model::{
    Analysis, Field, FieldClass, MessageModel, ProbeModel, ResponseModel, StateSource, TPart,
};
use crate::capture::model::CorpusRef;
use crate::capture::view::{CaptureMeta, Captures, RunView};
use crate::compiler::request::bodiless_in_step;
use crate::corpus::TransportKind;
use crate::recognise::{DateFormat, find_dates, shannon, year_of};
use crate::segment::{Framing, Message, Protocol, SegmentOptions, Unit, UnitMeta, segment};
use crate::stats::{
    holm_adjust, ks_critical_d, ks_min_p, ks_two_sample, median_u64, van_elteren,
    van_elteren_detectable,
};
use crate::template::{MPart, match_parts};
use crate::util::{ByteString, escape_bytes};

/// Field values extracted from candidate runs: id → (capture, seq, value).
type Collected = HashMap<String, Vec<(usize, u64, Vec<u8>)>>;

/// Schema identifier.
pub const DIFF_SCHEMA: &str = "rsh-lab/diff@1";

/// Options of [`diff`].
#[derive(Clone, Debug)]
pub struct DiffOptions {
    /// Allowed deviation from the reference time offset, in seconds.
    pub time_tolerance_s: f64,
    /// KS significance level per route class.
    pub timing_alpha: f64,
    /// Minimum samples on each side for a timing verdict.
    pub timing_min_samples: usize,
    /// Allowed relative entropy deficit of a random field.
    pub entropy_slack: f64,
    /// Compare response times. When false no timing test runs and the report says so.
    pub timing: bool,
    /// Probes that send raw bytes to a TLS port and are answered with a TLS flight, with the
    /// shapes the reference showed. Their answers are compared by shape (record types,
    /// ServerHello fields but the random values, certificate shape, key exchange parameters):
    /// no two servers answer a hello with the same bytes, and a decoy has its own certificate.
    pub tls_flights: BTreeMap<String, BTreeSet<String>>,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            time_tolerance_s: 3.0,
            timing_alpha: 0.05,
            timing_min_samples: 3,
            entropy_slack: 0.25,
            timing: true,
            tls_flights: BTreeMap::new(),
        }
    }
}

/// What a finding is about (docs/03 §10 "Bytes" row, plus outcome and variables).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Check {
    Structure,
    StatusLine,
    HeaderNames,
    HeaderValues,
    Body,
    Framing,
    Outcome,
    Variables,
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        f.write_str(&s)
    }
}

/// One difference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub check: Check,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<usize>,
    /// Candidate run id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
}

/// Pass/fail of one check for one probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSummary {
    pub passed: bool,
    pub findings: usize,
}

/// Result for one probe.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProbeDiff {
    pub probe: String,
    pub route_class: String,
    pub passed: bool,
    pub runs: usize,
    pub checks: BTreeMap<Check, CheckSummary>,
    pub findings: Vec<Finding>,
}

/// Byte parity over the corpus.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Parity {
    pub passed: usize,
    pub failed: usize,
    pub total: usize,
    pub ratio: f64,
}

/// Timing comparison for one route class.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimingClass {
    pub class: String,
    pub reference_n: usize,
    pub candidate_n: usize,
    pub reference_median_us: u64,
    pub candidate_median_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ks_d: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p_value: Option<f64>,
    /// `None`: not enough samples for a verdict.
    pub passed: Option<bool>,
    /// What was tested: `ks-exact`, `ks-asymptotic`, or why the class was not tested.
    #[serde(default)]
    pub test: String,
    /// Holm-adjusted p-value (the class fails when it is below the family level).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p_adjusted: Option<f64>,
    /// Smallest p-value the test can give with these sample sizes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_p: Option<f64>,
    /// Smallest KS distance that fails this class at the strictest Holm step (`α / family`);
    /// absent when no distance can (the class can only fail through the omnibus test).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_d: Option<f64>,
}

/// The stratified omnibus timing test.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OmnibusTiming {
    /// `van-elteren`: stratified Wilcoxon rank-sum over route classes.
    pub test: String,
    pub strata: usize,
    pub z: f64,
    pub p_value: f64,
    pub p_adjusted: f64,
    /// Pooled estimate of P(candidate slower than reference).
    pub superiority: f64,
    /// `|P(candidate slower) − ½|` detected with 80 % power at the strictest Holm step.
    pub detectable_shift: f64,
    pub passed: bool,
}

/// How the timing verdict was reached (FORMATS.md §3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimingProcedure {
    /// `holm`: Holm–Bonferroni step-down over every test of the family.
    pub method: String,
    /// Family-wise level: the probability that the gate fails a candidate whose timing is
    /// distributed exactly like the reference is at most this.
    pub alpha: f64,
    /// Tests in the family (classes tested plus the omnibus test).
    pub family: usize,
    /// Classes tested alone (members of the family).
    pub classes_tested: usize,
    /// Classes covered by the omnibus test only: too few samples on a side, or a smallest
    /// attainable p-value above `class_level` (Tarone's rule).
    pub classes_untested: usize,
    /// Fewest samples per side for a per-class test.
    pub min_samples: usize,
    /// Tarone's level `alpha / K`: a class enters the family only when its smallest
    /// attainable p-value is at most this. Depends on sample sizes alone.
    #[serde(default)]
    pub class_level: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omnibus: Option<OmnibusTiming>,
}

/// A candidate capture used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateSummary {
    pub id: String,
    #[serde(rename = "ref")]
    pub ref_id: String,
    pub variant: String,
    pub runs: usize,
}

/// The diff document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiffReport {
    pub schema: String,
    pub tool: String,
    pub corpus: CorpusRef,
    /// Reference captures the model came from.
    pub reference: Vec<String>,
    /// `false` when the reference analysis itself had unexplained issues.
    pub reference_ok: bool,
    pub candidate: Vec<CandidateSummary>,
    pub byte_parity: Parity,
    pub probes: Vec<ProbeDiff>,
    pub timing: Vec<TimingClass>,
    /// Every test of the timing family passed after the Holm adjustment; `None` when nothing
    /// could be tested.
    pub timing_passed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing_procedure: Option<TimingProcedure>,
    /// Response times were not compared at all ([`DiffOptions::timing`] off).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timing_skipped: bool,
}

/// Renders a template for humans: literals escaped, fields as `⟨description⟩`.
pub fn render_template(parts: &[TPart], fields: &HashMap<&str, &Field>, max: usize) -> String {
    let mut out = String::new();
    for p in parts {
        match p {
            TPart::Lit(b) => out.push_str(&escape_bytes(b.as_bytes(), max)),
            TPart::Field(id) => {
                let d = fields
                    .get(id.as_str())
                    .map_or_else(|| "field".to_owned(), |f| f.class.describe());
                out.push('⟨');
                out.push_str(&d);
                out.push('⟩');
            }
        }
        if out.chars().count() > max {
            let cut: String = out.chars().take(max).collect();
            return cut + "…";
        }
    }
    out
}

struct Ctx<'a> {
    fields: HashMap<&'a str, &'a Field>,
    cand: &'a Captures,
    opts: &'a DiffOptions,
}

/// Per-run state while comparing one probe run.
struct RunState<'a> {
    run: &'a RunView,
    meta: &'a CaptureMeta,
    step: usize,
    /// Field values extracted so far in this run.
    values: HashMap<String, Vec<u8>>,
}

/// Expected literal value of a field that is fully determined by the candidate's context.
fn resolve(rs: &RunState<'_>, f: &Field) -> Result<Option<Vec<u8>>, String> {
    match &f.class {
        FieldClass::Persona {
            fact,
            transform,
            index,
            ..
        } => match rs
            .meta
            .target
            .facts
            .get(fact)
            .and_then(|v| v.get(index.unwrap_or(0)).or_else(|| v.first()))
        {
            Some(v) => Ok(Some(transform.apply(v).into_bytes())),
            None => Err(format!(
                "candidate target definition has no persona fact {fact:?}"
            )),
        },
        FieldClass::Client {
            source, transform, ..
        } => {
            let srcs = sources(rs.run, rs.step);
            match srcs.iter().find(|(s, _)| s == source) {
                Some((_, v)) => Ok(Some(transform.apply(v).into_bytes())),
                None => Err(format!("candidate run has no request value {source}")),
            }
        }
        FieldClass::State {
            source: StateSource::Echo { field },
        } => Ok(rs.values.get(field).cloned()),
        FieldClass::State {
            source: StateSource::Condition { by_label },
        } => Ok(by_label
            .get(&rs.meta.condition.label)
            .or_else(|| by_label.get("(baseline)"))
            .map(|b| b.0.clone())),
        _ => Ok(None),
    }
}

fn slot_bounds(f: &Field) -> (usize, usize) {
    match &f.class {
        FieldClass::Random {
            len_min, len_max, ..
        } => (*len_min, *len_max),
        FieldClass::Enumerated { values } => (
            values.iter().map(|v| v.0.len()).min().unwrap_or(0),
            values.iter().map(|v| v.0.len()).max().unwrap_or(0),
        ),
        FieldClass::Counter { .. }
        | FieldClass::Length { .. }
        | FieldClass::Epoch { .. }
        | FieldClass::Elapsed { .. } => (1, 20),
        FieldClass::Time { .. } => (1, f.len_max.saturating_add(16)),
        FieldClass::Unclassified { .. } => (f.len_min, f.len_max),
        _ => (0, f.len_max.saturating_mul(4).saturating_add(256)),
    }
}

struct Matched {
    /// (field id, span) of every field.
    fields: Vec<(String, Range<usize>)>,
}

#[allow(clippy::too_many_arguments)]
fn match_segment(
    ctx: &Ctx<'_>,
    rs: &RunState<'_>,
    parts: &[TPart],
    value: &[u8],
    check: Check,
    seg_key: &str,
    findings: &mut Vec<Finding>,
    line_numbers: bool,
) -> Option<Matched> {
    let mut resolved: Vec<Option<Vec<u8>>> = Vec::with_capacity(parts.len());
    for p in parts {
        match p {
            TPart::Lit(_) => resolved.push(None),
            TPart::Field(id) => {
                let r = match ctx.fields.get(id.as_str()) {
                    Some(f) => match resolve(rs, f) {
                        Ok(v) => v,
                        Err(msg) => {
                            findings.push(finding(
                                check,
                                rs,
                                Some(seg_key),
                                Some(id),
                                msg,
                                None,
                                None,
                            ));
                            None
                        }
                    },
                    None => None,
                };
                resolved.push(r);
            }
        }
    }
    let mparts: Vec<MPart<'_>> = parts
        .iter()
        .zip(&resolved)
        .map(|(p, r)| match (p, r) {
            (TPart::Lit(b), _) => MPart::Lit(b.as_bytes()),
            (TPart::Field(_), Some(v)) => MPart::Lit(v.as_slice()),
            (TPart::Field(id), None) => {
                let (min, max) = ctx
                    .fields
                    .get(id.as_str())
                    .map_or((0, usize::MAX), |f| slot_bounds(f));
                MPart::Slot { min, max }
            }
        })
        .collect();
    match match_parts(&mparts, value) {
        Ok(spans) => {
            let mut out = Vec::new();
            for (k, p) in parts.iter().enumerate() {
                if let TPart::Field(id) = p {
                    out.push((id.clone(), spans.get(k).cloned().unwrap_or(0..0)));
                }
            }
            Some(Matched { fields: out })
        }
        Err(fail) => {
            let at = fail.at.min(value.len());
            let expected_parts: Vec<TPart> = parts
                .iter()
                .zip(&resolved)
                .skip(fail.part.min(parts.len()))
                .map(|(p, r)| match (p, r) {
                    (TPart::Field(_), Some(v)) => TPart::Lit(ByteString(v.clone())),
                    _ => p.clone(),
                })
                .collect();
            let mut expected = render_template(&expected_parts, &ctx.fields, 100);
            if expected.is_empty() {
                expected = "(end of data)".into();
            }
            let actual_bytes = value.get(at..).unwrap_or(&[]);
            let actual = if actual_bytes.is_empty() {
                "(end of data)".to_owned()
            } else {
                escape_bytes(actual_bytes, 100)
            };
            let field = parts.get(fail.part).and_then(|p| match p {
                TPart::Field(id) => Some(id.clone()),
                TPart::Lit(_) => None,
            });
            let field =
                field.or_else(
                    || match fail.part.checked_sub(1).and_then(|i| parts.get(i)) {
                        Some(TPart::Field(id)) => Some(id.clone()),
                        _ => None,
                    },
                );
            let place = if line_numbers {
                let line = value
                    .get(..at)
                    .map_or(0, |b| b.iter().filter(|&&c| c == b'\n').count())
                    + 1;
                format!("line {line}, byte {at}")
            } else {
                format!("byte {at}")
            };
            findings.push(finding(
                check,
                rs,
                Some(seg_key),
                field.as_deref(),
                format!("bytes differ at {place}"),
                Some(expected),
                Some(actual),
            ));
            None
        }
    }
}

fn finding(
    check: Check,
    rs: &RunState<'_>,
    segment: Option<&str>,
    field: Option<&str>,
    message: String,
    expected: Option<String>,
    actual: Option<String>,
) -> Finding {
    Finding {
        check,
        step: Some(rs.step),
        run: Some(rs.run.run.run.clone()),
        segment: segment.map(str::to_owned),
        field: field.map(str::to_owned),
        message,
        expected,
        actual,
    }
}

/// Checks one extracted field value against its class.
#[allow(clippy::too_many_arguments)]
fn validate(
    ctx: &Ctx<'_>,
    rs: &RunState<'_>,
    f: &Field,
    value: &[u8],
    unit_meta: UnitMeta,
    check: Check,
    seg_key: &str,
    findings: &mut Vec<Finding>,
) {
    let mut fail = |msg: String, expected: Option<String>| {
        findings.push(finding(
            check,
            rs,
            Some(seg_key),
            Some(&f.id),
            msg,
            expected,
            Some(escape_bytes(value, 100)),
        ));
    };
    let t = rs.run.response_unix(rs.step);
    let tol = ctx.opts.time_tolerance_s;
    match &f.class {
        FieldClass::Time {
            style,
            offset_s,
            jitter_s,
        } => {
            let d = find_dates(value)
                .into_iter()
                .find(|d| d.range == (0..value.len()));
            match d {
                None => fail(
                    "not a date in the reference format".into(),
                    Some(format!("{:?} date like {}", style.format, example(f))),
                ),
                Some(d) if d.style != *style => fail(
                    format!("date style differs: {:?}", d.style),
                    Some(format!("{style:?}")),
                ),
                Some(d) => {
                    let off = if style.format == DateFormat::TimeOfDay {
                        let now = t.rem_euclid(86_400.0);
                        Some(
                            (d.seconds_of_day() as f64 - now + 43_200.0).rem_euclid(86_400.0)
                                - 43_200.0,
                        )
                    } else {
                        d.unix(year_of(t)).map(|u| u - t)
                    };
                    match off {
                        Some(o) if (o - offset_s).abs() <= tol + jitter_s => {}
                        Some(o) => fail(
                            format!("time offset {o:+.1}s, reference {offset_s:+.1}s"),
                            None,
                        ),
                        None => fail("impossible date".into(), None),
                    }
                }
            }
        }
        FieldClass::Epoch {
            digits,
            offset_s,
            jitter_s,
            unit,
        } => {
            let scale = match unit.as_str() {
                "ms" => 1e3,
                "us" => 1e6,
                _ => 1.0,
            };
            let n = std::str::from_utf8(value)
                .ok()
                .and_then(|s| s.parse::<u64>().ok());
            match n {
                Some(n) if value.len() == *digits => {
                    let o = n as f64 / scale - t;
                    if (o - offset_s).abs() > tol + jitter_s {
                        fail(
                            format!("time offset {o:+.1}s, reference {offset_s:+.1}s"),
                            None,
                        );
                    }
                }
                _ => fail(
                    format!("expected a {digits}-digit Unix time in {unit}"),
                    None,
                ),
            }
        }
        FieldClass::Elapsed { .. } | FieldClass::Counter { .. } => {
            let hex = matches!(&f.class, FieldClass::Counter { base: 16, .. });
            let ok = !value.is_empty()
                && value.iter().all(|b| {
                    if hex {
                        b.is_ascii_hexdigit()
                    } else {
                        b.is_ascii_digit()
                    }
                });
            let width_ok = match &f.class {
                FieldClass::Counter { width: Some(w), .. } => value.len() == *w,
                _ => true,
            };
            if !ok || !width_ok {
                fail("expected a decimal number".into(), Some(example(f)));
            }
        }
        FieldClass::Random {
            alphabet,
            len_min,
            len_max,
            structure,
            fixed,
            ..
        } => {
            if value.len() < *len_min || value.len() > *len_max {
                fail(
                    format!("length {} outside {len_min}..={len_max}", value.len()),
                    Some(example(f)),
                );
            } else if let Some(b) = value.iter().find(|&&b| !alphabet.contains(b)) {
                fail(
                    format!(
                        "byte {:?} outside the reference alphabet {alphabet:?}",
                        char::from(*b)
                    ),
                    Some(example(f)),
                );
            } else if !structure.accepts(value) {
                fail(
                    format!("does not have the reference structure {structure:?}"),
                    Some(example(f)),
                );
            } else if let Some(fc) = fixed.iter().find(|fc| value.get(fc.pos) != Some(&fc.byte)) {
                fail(
                    format!("position {} must be {:?}", fc.pos, char::from(fc.byte)),
                    Some(example(f)),
                );
            }
        }
        FieldClass::Enumerated { values } => {
            if !values.iter().any(|v| v.0 == value) {
                fail(
                    "not one of the reference values".into(),
                    Some(
                        values
                            .iter()
                            .map(|v| escape_bytes(&v.0, 40))
                            .collect::<Vec<_>>()
                            .join(" | "),
                    ),
                );
            }
        }
        FieldClass::Length { of, base } => {
            let parsed = std::str::from_utf8(value)
                .ok()
                .and_then(|s| usize::from_str_radix(s, *base).ok());
            let actual = match unit_meta {
                UnitMeta::ContentLength { body_len } => Some(body_len),
                UnitMeta::ChunkSize { data_len } => Some(data_len),
                UnitMeta::None => None,
            };
            if parsed.is_none() || (actual.is_some() && parsed != actual) {
                fail(
                    format!("does not equal the {of} length"),
                    actual.map(|a| {
                        if *base == 16 {
                            format!("{a:x}")
                        } else {
                            a.to_string()
                        }
                    }),
                );
            }
        }
        FieldClass::Unclassified { reason, .. } => fail(
            format!("reference field is unclassified ({reason}); cannot normalise"),
            None,
        ),
        FieldClass::Explained { .. } => {
            if value.len() < f.len_min
                || value.len() > f.len_max.saturating_mul(2).max(f.len_max + 8)
            {
                fail("length far from the reference".into(), Some(example(f)));
            }
        }
        FieldClass::Persona { .. } | FieldClass::Client { .. } | FieldClass::State { .. } => {}
    }
}

fn example(f: &Field) -> String {
    f.examples
        .first()
        .map_or_else(String::new, |e| escape_bytes(&e.0, 80))
}

fn header_key_map(i: usize, m: &Message) -> HashMap<String, (Vec<u8>, &Unit)> {
    let mut occ: HashMap<Vec<u8>, usize> = HashMap::new();
    let mut out = HashMap::new();
    for (name, u) in &m.headers {
        let l = name.to_ascii_lowercase();
        let c = occ.entry(l.clone()).or_insert(0);
        out.insert(
            format!("m{i}/h/{}/{}", String::from_utf8_lossy(&l), c),
            (name.clone(), u),
        );
        *c += 1;
    }
    out
}

fn compare_header_names(
    rs: &RunState<'_>,
    mm: &MessageModel,
    cm: &Message,
    i: usize,
    findings: &mut Vec<Finding>,
) {
    let actual: Vec<Vec<u8>> = cm.headers.iter().map(|(n, _)| n.clone()).collect();
    // Any header sequence the reference showed is a match.
    if mm
        .header_sequences()
        .iter()
        .any(|seq| seq.len() == actual.len() && seq.iter().zip(&actual).all(|(e, a)| e.0 == *a))
    {
        return;
    }
    // Otherwise compare with the observed sequence sharing the most names in place.
    let expected: Vec<Vec<u8>> = mm
        .header_sequences()
        .into_iter()
        .max_by_key(|seq| {
            let same = seq.iter().zip(&actual).filter(|(e, a)| e.0 == **a).count();
            (same, std::cmp::Reverse(seq.len().abs_diff(actual.len())))
        })
        .map(|seq| seq.iter().map(|b| b.0.clone()).collect())
        .unwrap_or_default();
    let optional: BTreeSet<String> = mm
        .head
        .iter()
        .filter(|s| s.optional)
        .map(|s| s.key.clone())
        .collect();
    let show = |v: &[Vec<u8>]| {
        v.iter()
            .map(|n| escape_bytes(n, 60))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let seg = format!("m{i}/headers");
    let lower =
        |v: &[Vec<u8>]| -> Vec<Vec<u8>> { v.iter().map(|n| n.to_ascii_lowercase()).collect() };
    let el = lower(&expected);
    let al = lower(&actual);
    let mut specific = 0usize;
    // Casing: same name ignoring case, different bytes.
    for n in &actual {
        if let Some(e) = expected
            .iter()
            .find(|e| e.eq_ignore_ascii_case(n) && *e != n)
        {
            findings.push(finding(
                Check::HeaderNames,
                rs,
                Some(&seg),
                None,
                format!("header name casing differs for {}", escape_bytes(e, 60)),
                Some(escape_bytes(e, 60)),
                Some(escape_bytes(n, 60)),
            ));
            specific += 1;
        }
    }
    let count = |v: &[Vec<u8>], n: &[u8]| v.iter().filter(|x| x.as_slice() == n).count();
    let mut seen = BTreeSet::new();
    for n in &el {
        if seen.insert(n.clone()) && count(&al, n) < count(&el, n) {
            let key = format!("m{i}/h/{}/{}", String::from_utf8_lossy(n), count(&al, n));
            if !optional.contains(&key) {
                findings.push(finding(
                    Check::HeaderNames,
                    rs,
                    Some(&seg),
                    None,
                    format!("missing header {}", String::from_utf8_lossy(n)),
                    None,
                    None,
                ));
                specific += 1;
            }
        }
    }
    let mut seen = BTreeSet::new();
    for n in &al {
        if seen.insert(n.clone()) && count(&al, n) > count(&el, n) {
            findings.push(finding(
                Check::HeaderNames,
                rs,
                Some(&seg),
                None,
                format!("unexpected header {}", String::from_utf8_lossy(n)),
                None,
                None,
            ));
            specific += 1;
        }
    }
    let common_e: Vec<&Vec<u8>> = el.iter().filter(|n| al.contains(n)).collect();
    let common_a: Vec<&Vec<u8>> = al.iter().filter(|n| el.contains(n)).collect();
    if common_e != common_a || specific == 0 {
        findings.push(finding(
            Check::HeaderNames,
            rs,
            Some(&seg),
            None,
            "header order differs".into(),
            Some(show(&expected)),
            Some(show(&actual)),
        ));
    }
}

fn body_bytes<'d>(data: &'d [u8], m: &Message) -> (&'d [u8], usize) {
    let start = m
        .body
        .first()
        .map(|u| u.range.start)
        .or_else(|| m.eoh.as_ref().map(|u| u.range.end))
        .unwrap_or(0);
    let end = m.body.last().map_or(start, |u| u.range.end);
    (data.get(start..end).unwrap_or(&[]), start)
}

fn body_unit_meta(m: &Message, abs: usize) -> UnitMeta {
    m.body
        .iter()
        .find(|u| u.range.contains(&abs))
        .map_or(UnitMeta::None, |u| u.meta)
}

#[allow(clippy::too_many_arguments)]
fn compare_message(
    ctx: &Ctx<'_>,
    rs: &mut RunState<'_>,
    i: usize,
    mm: &MessageModel,
    cm: &Message,
    data: &[u8],
    collected: &mut Collected,
    findings: &mut Vec<Finding>,
) {
    let mut extracted: Vec<(String, Vec<u8>, UnitMeta, Check, String)> = Vec::new();
    if mm.framing != cm.framing && mm.framing != Framing::None {
        findings.push(finding(
            Check::Framing,
            rs,
            Some(&format!("m{i}")),
            None,
            "message framing differs".into(),
            Some(format!("{:?}", mm.framing)),
            Some(format!("{:?}", cm.framing)),
        ));
    }
    let heads = header_key_map(i, cm);
    for seg in &mm.head {
        let (check, unit): (Check, Option<&Unit>) = if seg.key.ends_with("/status") {
            (Check::StatusLine, cm.status.as_ref())
        } else if seg.key.ends_with("/eoh") {
            (Check::Framing, cm.eoh.as_ref())
        } else {
            (Check::HeaderValues, heads.get(&seg.key).map(|(_, u)| *u))
        };
        let Some(u) = unit else {
            if check != Check::HeaderValues && !seg.optional {
                findings.push(finding(
                    check,
                    rs,
                    Some(&seg.key),
                    None,
                    "missing".into(),
                    Some(render_template(&seg.template, &ctx.fields, 100)),
                    None,
                ));
            }
            continue;
        };
        let raw = data.get(u.range.clone()).unwrap_or(&[]);
        // Header-name casing is reported once by the header-names check; match the value with
        // the reference casing so it is not reported twice.
        let fixed = match (check, heads.get(&seg.key), seg.template.first()) {
            (Check::HeaderValues, Some((name, _)), Some(TPart::Lit(lit)))
                if lit.0.len() >= name.len()
                    && lit
                        .0
                        .get(..name.len())
                        .is_some_and(|p| p.eq_ignore_ascii_case(name))
                    && raw.len() >= name.len() =>
            {
                let mut v = lit.0.get(..name.len()).unwrap_or(&[]).to_vec();
                v.extend_from_slice(raw.get(name.len()..).unwrap_or(&[]));
                Some(v)
            }
            _ => None,
        };
        let value: &[u8] = fixed.as_deref().unwrap_or(raw);
        if let Some(m) = match_segment(
            ctx,
            rs,
            &seg.template,
            value,
            check,
            &seg.key,
            findings,
            false,
        ) {
            for (id, span) in m.fields {
                let v = value.get(span).unwrap_or(&[]).to_vec();
                extracted.push((id, v, u.meta, check, seg.key.clone()));
            }
        }
    }
    if !mm.header_order.is_empty() || !cm.headers.is_empty() {
        compare_header_names(rs, mm, cm, i, findings);
    }
    let (body, body_start) = body_bytes(data, cm);
    let key = format!("m{i}/body");
    // Each body shape the reference showed is tried; the first that matches without a
    // finding is the candidate's. When none does, the findings are those of the first shape.
    let shapes = mm.body_shapes();
    let mut chosen: Option<(Option<Matched>, Vec<Finding>)> = None;
    let mut first_try: Option<(Option<Matched>, Vec<Finding>)> = None;
    for shape in &shapes {
        let parts: Vec<TPart> = shape
            .iter()
            .flat_map(|s| s.template.iter().cloned())
            .collect();
        let parts = merge_literals(parts);
        let mut f = Vec::new();
        let m = match_segment(ctx, rs, &parts, body, Check::Body, &key, &mut f, true);
        if f.is_empty() && m.is_some() {
            chosen = Some((m, f));
            break;
        }
        if first_try.is_none() {
            first_try = Some((m, f));
        }
    }
    let (matched, body_findings) = chosen.or(first_try).unwrap_or((None, Vec::new()));
    findings.extend(body_findings);
    if let Some(m) = matched {
        for (id, span) in m.fields {
            let meta = body_unit_meta(cm, body_start + span.start);
            let v = body.get(span).unwrap_or(&[]).to_vec();
            let seg_key = ctx
                .fields
                .get(id.as_str())
                .map_or_else(|| key.clone(), |f| f.segment.clone());
            extracted.push((id, v, meta, Check::Body, seg_key));
        }
    }
    for (id, v, meta, check, seg_key) in extracted {
        if let Some(f) = ctx.fields.get(id.as_str()) {
            validate(ctx, rs, f, &v, meta, check, &seg_key, findings);
        }
        collected
            .entry(id.clone())
            .or_default()
            .push((rs.run.capture, rs.run.run.seq, v.clone()));
        rs.values.insert(id, v);
    }
}

fn merge_literals(parts: Vec<TPart>) -> Vec<TPart> {
    let mut out: Vec<TPart> = Vec::new();
    for p in parts {
        match (out.last_mut(), p) {
            (Some(TPart::Lit(a)), TPart::Lit(b)) => a.0.extend_from_slice(&b.0),
            (_, p) => out.push(p),
        }
    }
    out.retain(|p| !matches!(p, TPart::Lit(b) if b.0.is_empty()));
    out
}

/// The answer to a hand-built ClientHello, by the shape of its TLS flight.
fn compare_flight(rs: &RunState<'_>, shapes: &BTreeSet<String>, findings: &mut Vec<Finding>) {
    let data = rs.run.step_rx(rs.step);
    match crate::tlsref::flight_shape(data) {
        Some(shape) if shapes.contains(&shape) => {}
        shape => findings.push(finding(
            Check::Structure,
            rs,
            None,
            None,
            "the TLS flight differs".into(),
            shapes.iter().next().cloned(),
            Some(shape.unwrap_or_else(|| escape_bytes(data, 100))),
        )),
    }
}

fn compare_response(
    ctx: &Ctx<'_>,
    rs: &mut RunState<'_>,
    resp: &ResponseModel,
    transport: TransportKind,
    collected: &mut Collected,
    findings: &mut Vec<Finding>,
) {
    let data = rs.run.step_rx(resp.step);
    let opts = SegmentOptions {
        window: resp.window,
        datagrams: (transport == TransportKind::Udp).then(|| rs.run.chunk_ranges(resp.step)),
        force_generic: resp.protocol == Protocol::Generic,
        bodiless: bodiless_in_step(rs.run, resp.step),
    };
    let seg = segment(data, &opts);
    match resp.protocol {
        Protocol::Empty => {
            if !data.is_empty() {
                findings.push(finding(
                    Check::Structure,
                    rs,
                    None,
                    None,
                    "the reference sent nothing here".into(),
                    Some("(no bytes)".into()),
                    Some(escape_bytes(data, 100)),
                ));
            }
            return;
        }
        p if p.structured() && seg.protocol != p => {
            findings.push(finding(
                Check::Structure,
                rs,
                None,
                None,
                format!("expected a {} response", p.label()),
                None,
                Some(if data.is_empty() {
                    "(no bytes)".into()
                } else {
                    escape_bytes(data, 100)
                }),
            ));
            return;
        }
        _ => {}
    }
    if seg.messages.len() != resp.messages.len() {
        findings.push(finding(
            Check::Structure,
            rs,
            None,
            None,
            format!(
                "{} messages, reference {}",
                seg.messages.len(),
                resp.messages.len()
            ),
            None,
            None,
        ));
    }
    let empty = Message {
        status: None,
        headers: Vec::new(),
        eoh: None,
        body: Vec::new(),
        framing: Framing::None,
    };
    for (i, mm) in resp.messages.iter().enumerate() {
        let cm = seg.messages.get(i).unwrap_or(&empty);
        compare_message(ctx, rs, i, mm, cm, data, collected, findings);
    }
}

fn cross_run_checks(ctx: &Ctx<'_>, collected: &Collected, findings: &mut Vec<Finding>) {
    let mut ids: Vec<&String> = collected.keys().collect();
    ids.sort();
    for id in ids {
        let Some(f) = ctx.fields.get(id.as_str()) else {
            continue;
        };
        let Some(vals) = collected.get(id) else {
            continue;
        };
        let mk = |message: String, expected: Option<String>, actual: Option<String>| Finding {
            check: Check::Variables,
            step: Some(f.step),
            run: None,
            segment: Some(f.segment.clone()),
            field: Some(f.id.clone()),
            message,
            expected,
            actual,
        };
        match &f.class {
            FieldClass::Random {
                distinct,
                samples,
                entropy,
                ..
            } => {
                let n = vals.len();
                let d = vals.iter().map(|v| &v.2).collect::<BTreeSet<_>>().len();
                if n >= 2 && distinct == samples && d < n {
                    findings.push(mk(
                        format!("random value repeats: {d} distinct in {n} runs"),
                        Some(format!("all distinct (reference {distinct}/{samples})")),
                        Some(escape_bytes(
                            &vals.first().map(|v| v.2.clone()).unwrap_or_default(),
                            60,
                        )),
                    ));
                } else if n >= 3 {
                    let refs: Vec<&[u8]> = vals.iter().map(|v| v.2.as_slice()).collect();
                    let h = shannon(&refs);
                    if h < entropy.observed_bits_per_char * (1.0 - ctx.opts.entropy_slack) {
                        findings.push(mk(
                            format!(
                                "entropy {h:.2} bits/char, reference {:.2}",
                                entropy.observed_bits_per_char
                            ),
                            None,
                            None,
                        ));
                    }
                }
            }
            FieldClass::Counter { .. } => {
                let mut by_cap: BTreeMap<usize, Vec<(u64, u64)>> = BTreeMap::new();
                for (cap, seq, v) in vals {
                    if let Some(n) = std::str::from_utf8(v)
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        by_cap.entry(*cap).or_default().push((*seq, n));
                    }
                }
                for seq in by_cap.values_mut() {
                    seq.sort_unstable();
                    if seq.windows(2).any(|w| match (w.first(), w.get(1)) {
                        (Some(a), Some(b)) => b.1 <= a.1,
                        _ => false,
                    }) {
                        findings.push(mk(
                            "counter does not increase between runs".into(),
                            None,
                            Some(
                                seq.iter()
                                    .map(|x| x.1.to_string())
                                    .collect::<Vec<_>>()
                                    .join(", "),
                            ),
                        ));
                        break;
                    }
                }
            }
            _ => {}
        }
    }
}

/// What the reference writes identically in one answer (see `Field::same_as`), the candidate
/// writes identically too: each value drawn on its own would pass its class and give the page
/// away.
fn compare_equal_values(ctx: &Ctx<'_>, rs: &RunState<'_>, findings: &mut Vec<Finding>) {
    let mut ids: Vec<&String> = rs.values.keys().collect();
    ids.sort();
    for id in ids {
        let Some(f) = ctx.fields.get(id.as_str()) else {
            continue;
        };
        let Some(first) = &f.same_as else {
            continue;
        };
        let (Some(a), Some(b)) = (rs.values.get(first), rs.values.get(id)) else {
            continue;
        };
        if a != b {
            findings.push(Finding {
                check: Check::Variables,
                step: Some(f.step),
                run: Some(rs.run.run.run.clone()),
                segment: Some(f.segment.clone()),
                field: Some(f.id.clone()),
                message: format!("differs from {first}, which every reference run writes the same"),
                expected: Some(escape_bytes(a, 60)),
                actual: Some(escape_bytes(b, 60)),
            });
        }
    }
}

fn compare_probe(
    ctx: &Ctx<'_>,
    pm: &ProbeModel,
    timing: &mut BTreeMap<String, Vec<u64>>,
) -> ProbeDiff {
    let runs = ctx.cand.runs_of(&pm.probe);
    let mut findings = Vec::new();
    let mut collected: Collected = HashMap::new();
    if runs.is_empty() {
        findings.push(Finding {
            check: Check::Structure,
            step: None,
            run: None,
            segment: None,
            field: None,
            message: "no candidate run of this probe".into(),
            expected: None,
            actual: None,
        });
    }
    for run in &runs {
        let Some(meta) = ctx.cand.meta.get(run.capture) else {
            continue;
        };
        let mut rs = RunState {
            run,
            meta,
            step: 0,
            values: HashMap::new(),
        };
        if pm.outcome.consistent
            && (run.run.outcome.kind != pm.outcome.kind || run.run.outcome.by != pm.outcome.by)
        {
            findings.push(finding(
                Check::Outcome,
                &rs,
                None,
                None,
                "connection outcome differs".into(),
                Some(format!("{} by {:?}", pm.outcome.kind, pm.outcome.by)),
                Some(format!(
                    "{} by {:?}{}",
                    run.run.outcome.kind,
                    run.run.outcome.by,
                    run.run
                        .outcome
                        .detail
                        .as_ref()
                        .map_or_else(String::new, |d| format!(" ({d})"))
                )),
            ));
        }
        for resp in &pm.responses {
            rs.step = resp.step;
            match ctx.opts.tls_flights.get(&pm.probe) {
                Some(shapes) => compare_flight(&rs, shapes, &mut findings),
                None => compare_response(
                    ctx,
                    &mut rs,
                    resp,
                    pm.transport,
                    &mut collected,
                    &mut findings,
                ),
            }
            if let Some(us) = run.run.step(resp.step).and_then(|s| s.response_us) {
                timing.entry(pm.route_class.clone()).or_default().push(us);
            }
        }
        compare_equal_values(ctx, &rs, &mut findings);
    }
    cross_run_checks(ctx, &collected, &mut findings);
    let mut checks = BTreeMap::new();
    for c in [
        Check::Structure,
        Check::StatusLine,
        Check::HeaderNames,
        Check::HeaderValues,
        Check::Body,
        Check::Framing,
        Check::Outcome,
        Check::Variables,
    ] {
        let n = findings.iter().filter(|f| f.check == c).count();
        checks.insert(
            c,
            CheckSummary {
                passed: n == 0,
                findings: n,
            },
        );
    }
    ProbeDiff {
        probe: pm.probe.clone(),
        route_class: pm.route_class.clone(),
        passed: findings.is_empty(),
        runs: runs.len(),
        checks,
        findings,
    }
}

/// Compares candidate captures against the reference analysis.
pub fn diff(an: &Analysis, cand: &Captures, opts: &DiffOptions) -> DiffReport {
    let ctx = Ctx {
        fields: an.fields.iter().map(|f| (f.id.as_str(), f)).collect(),
        cand,
        opts,
    };
    let mut cand_timing: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let probes: Vec<ProbeDiff> = an
        .probes
        .iter()
        .map(|pm| compare_probe(&ctx, pm, &mut cand_timing))
        .collect();
    let passed = probes.iter().filter(|p| p.passed).count();
    let total = probes.len();
    // A class compares like with like: when the candidate ran some of its probes, only the
    // reference's samples of those probes count (a probe it did not run, such as a TLS probe a
    // TCP replay skips, adds no sample to either side; its absence fails the byte comparison
    // instead). A class none of whose probes ran is listed with the reference's samples only.
    let ran = |probe: &str| cand.runs.iter().any(|r| r.run.probe == probe);
    let classes_run: std::collections::BTreeSet<&str> = an
        .probes
        .iter()
        .filter(|pm| ran(&pm.probe))
        .map(|pm| pm.route_class.as_str())
        .collect();
    let mut ref_timing: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for pm in &an.probes {
        if classes_run.contains(pm.route_class.as_str()) && !ran(&pm.probe) {
            continue;
        }
        for r in &pm.responses {
            ref_timing
                .entry(pm.route_class.clone())
                .or_default()
                .extend(r.response_us.iter().copied());
        }
    }
    let (timing, timing_passed, timing_procedure) = if opts.timing {
        timing_family(&ref_timing, &cand_timing, opts)
    } else {
        (Vec::new(), None, None)
    };
    DiffReport {
        schema: DIFF_SCHEMA.to_owned(),
        tool: format!("rsh-lab {}", env!("CARGO_PKG_VERSION")),
        corpus: an.corpus.clone(),
        reference: an.captures.iter().map(|c| c.id.clone()).collect(),
        reference_ok: an.verdict.ok,
        candidate: cand
            .meta
            .iter()
            .enumerate()
            .map(|(i, m)| CandidateSummary {
                id: m.id.clone(),
                ref_id: m.target.ref_id.clone(),
                variant: m.target.variant.clone(),
                runs: cand.runs.iter().filter(|r| r.capture == i).count(),
            })
            .collect(),
        byte_parity: Parity {
            passed,
            failed: total - passed,
            total,
            ratio: if total == 0 {
                0.0
            } else {
                passed as f64 / total as f64
            },
        },
        probes,
        timing,
        timing_passed,
        timing_procedure,
        timing_skipped: !opts.timing,
    }
}

/// Timing verdict over route classes (docs/03 §10–§11, FORMATS.md §3):
///
/// 1. each class with at least `timing_min_samples` samples per side gets a two-sided
///    two-sample KS test (exact distribution when feasible);
/// 2. every class with samples on both sides is a stratum of one van Elteren test, which sees a
///    shift common to many classes even when each has too few samples to show it;
/// 3. Holm–Bonferroni over the family (classes tested + omnibus) at `timing_alpha`: the gate's
///    family-wise false-alarm rate is at most `timing_alpha` under any dependence.
pub fn timing_family(
    ref_timing: &BTreeMap<String, Vec<u64>>,
    cand_timing: &BTreeMap<String, Vec<u64>>,
    opts: &DiffOptions,
) -> (Vec<TimingClass>, Option<bool>, Option<TimingProcedure>) {
    let alpha = opts.timing_alpha;
    let mut timing = Vec::new();
    let mut ks_of = Vec::new();
    let mut strata = Vec::new();
    for (class, rv) in ref_timing {
        let cv = cand_timing.get(class).cloned().unwrap_or_default();
        let a: Vec<f64> = rv.iter().map(|&x| x as f64).collect();
        let b: Vec<f64> = cv.iter().map(|&x| x as f64).collect();
        let enough = rv.len() >= opts.timing_min_samples.max(1)
            && cv.len() >= opts.timing_min_samples.max(1);
        let ks = if enough { ks_two_sample(&a, &b) } else { None };
        if !a.is_empty() && !b.is_empty() {
            strata.push((a, b));
        }
        ks_of.push(ks);
        timing.push(TimingClass {
            class: class.clone(),
            reference_n: rv.len(),
            candidate_n: cv.len(),
            reference_median_us: median_u64(rv),
            candidate_median_us: median_u64(&cv),
            ks_d: ks.map(|k| k.d),
            p_value: ks.map(|k| k.p_value),
            passed: None,
            test: match ks {
                Some(k) if k.exact => "ks-exact".into(),
                Some(_) => "ks-asymptotic".into(),
                None => format!(
                    "not tested: fewer than {} samples per side (omnibus only)",
                    opts.timing_min_samples.max(1)
                ),
            },
            p_adjusted: None,
            min_p: None,
            critical_d: None,
        });
    }
    let omni = van_elteren(&strata);
    // Tarone's rule: a class enters the family only when its test can reach the strictest
    // level at all. `min_p` depends on the sample sizes alone, so the family is fixed before
    // any timing is looked at and Holm over it keeps the family-wise rate at most `alpha`.
    let min_ps: Vec<Option<f64>> = ks_of
        .iter()
        .map(|k| k.map(|k| ks_min_p(k.n, k.m)))
        .collect();
    let omni_n = usize::from(omni.is_some());
    let mut k_star = 1usize;
    loop {
        let level = alpha / k_star as f64;
        let m = min_ps.iter().flatten().filter(|&&p| p <= level).count() + omni_n;
        if m <= k_star {
            break;
        }
        k_star += 1;
    }
    let in_family: Vec<bool> = min_ps
        .iter()
        .map(|p| p.is_some_and(|p| p <= alpha / k_star as f64))
        .collect();
    // The family: classes in it, then the omnibus test.
    let mut pvals: Vec<f64> = ks_of
        .iter()
        .zip(&in_family)
        .filter_map(|(k, &f)| k.filter(|_| f).map(|k| k.p_value))
        .collect();
    if let Some(o) = &omni {
        pvals.push(o.p_value);
    }
    let family = pvals.len();
    if family == 0 {
        return (timing, None, None);
    }
    let adjusted = holm_adjust(&pvals);
    let strictest = alpha / family as f64;
    let mut it = adjusted.iter();
    let mut all_pass = true;
    for ((t, ks), &f) in timing.iter_mut().zip(&ks_of).zip(&in_family) {
        let Some(k) = ks else { continue };
        t.min_p = Some(ks_min_p(k.n, k.m));
        if !f {
            t.test = format!(
                "{} computed, not in the family: its smallest p ({:.2e}) cannot reach {:.2e} \
                 (omnibus only)",
                t.test,
                ks_min_p(k.n, k.m),
                alpha / k_star as f64
            );
            continue;
        }
        let adj = it.next().copied().unwrap_or(1.0);
        t.p_adjusted = Some(adj);
        t.passed = Some(adj > alpha);
        all_pass &= adj > alpha;
        t.critical_d = ks_critical_d(k.n, k.m, strictest);
    }
    let omnibus = omni.map(|o| {
        let adj = it.next().copied().unwrap_or(1.0);
        all_pass &= adj > alpha;
        OmnibusTiming {
            test: "van-elteren".into(),
            strata: o.strata,
            z: o.z,
            p_value: o.p_value,
            p_adjusted: adj,
            superiority: o.superiority,
            detectable_shift: van_elteren_detectable(o.information, strictest, 0.8),
            passed: adj > alpha,
        }
    });
    let tested = in_family.iter().filter(|&&f| f).count();
    let procedure = TimingProcedure {
        method: "holm".into(),
        alpha,
        family,
        classes_tested: tested,
        classes_untested: timing.len() - tested,
        min_samples: opts.timing_min_samples.max(1),
        class_level: alpha / k_star as f64,
        omnibus,
    };
    (timing, Some(all_pass), Some(procedure))
}

#[cfg(test)]
mod tests;
