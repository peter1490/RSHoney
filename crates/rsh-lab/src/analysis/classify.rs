//! Classification of one varying field from its values across reference runs (docs/03 §4.3).
//!
//! Checks run in a fixed order; the first that explains every observation wins:
//! length → time → client reflection → persona fact → state echo → elapsed → counter →
//! random/enumerated → state by history → unclassified (with a hint).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::analysis::model::{FieldClass, FixedChar, StateSource};
use crate::capture::model::ConditionKind;
use crate::capture::view::{CaptureMeta, RunView};
use crate::recognise::{
    Alphabet, DateFormat, Entropy, Structure, Transform, find_dates, fixed_positions, shannon,
    year_of,
};
use crate::segment::UnitMeta;
use crate::util::{ByteString, FORM_TYPE, find, form_fields};

/// One observation of a field.
#[derive(Clone, Debug)]
pub struct Obs<'a> {
    pub value: &'a [u8],
    pub run: &'a RunView,
    pub meta: &'a CaptureMeta,
    /// Step index of the response.
    pub step: usize,
    /// Wall-clock time of the response (Unix seconds).
    pub t: f64,
    /// When the request began to arrive, when known (Unix seconds).
    pub began: Option<f64>,
    pub unit_meta: UnitMeta,
    /// Fields of earlier responses of the same connection: (field id, value).
    pub earlier: &'a [(String, Vec<u8>)],
}

/// Tunables.
#[derive(Clone, Debug)]
pub struct ClassifyOptions {
    /// Largest spread of (value − capture time) for a time-derived field, in seconds.
    pub time_tolerance_s: f64,
}

impl Default for ClassifyOptions {
    fn default() -> Self {
        Self {
            time_tolerance_s: 3.0,
        }
    }
}

/// Request-side values a response may reflect, by source name.
pub fn sources(run: &RunView, before_step: usize) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for e in run.run.expansions.iter().filter(|e| e.step < before_step) {
        let n = counts.entry(e.expr.as_str()).or_insert(0);
        out.push((format!("placeholder:{}@{}", e.expr, n), e.value.clone()));
        *n += 1;
    }
    form_sources(run, before_step, &mut out);
    out.push(("target.host".into(), run.run.target.vhost.clone()));
    if let Some(ip) = run.target_ip() {
        out.push(("target.addr".into(), ip));
    }
    out.push(("target.port".into(), run.run.target.port.to_string()));
    if let Some(ip) = run.client_ip() {
        out.push(("client.addr".into(), ip));
    }
    if let Some(p) = run.client_port() {
        out.push(("client.port".into(), p));
    }
    out
}

/// The fields of the forms sent before `before_step` that hold something the probe drew or
/// read from the persona, as the server reads them: `form:<name>`. A field the probe writes
/// literally is not a source: nothing tells its echo from what the page says anyway.
fn form_sources(run: &RunView, before_step: usize, out: &mut Vec<(String, String)>) {
    let mut named: BTreeSet<Vec<u8>> = BTreeSet::new();
    for step in run.run.steps.iter().filter(|s| s.index < before_step) {
        let Some([from, to]) = step.tx else {
            continue;
        };
        let range = usize::try_from(from).unwrap_or(usize::MAX)..usize::try_from(to).unwrap_or(0);
        let Some(sent) = run.tx.get(range.clone()) else {
            continue;
        };
        let Some(head) = find(sent, b"\r\n\r\n") else {
            continue;
        };
        let is_form = sent[..head].split(|&b| b == b'\n').any(|line| {
            let line = line.to_ascii_lowercase();
            line.strip_prefix(b"content-type:")
                .is_some_and(|v| v.trim_ascii().starts_with(FORM_TYPE))
        });
        if !is_form {
            continue;
        }
        let body_at = head + 4;
        for field in form_fields(sent.get(body_at..).unwrap_or_default()) {
            if !named.insert(field.name.clone()) {
                continue;
            }
            let at = range.start + body_at + field.raw.start;
            let end = range.start + body_at + field.raw.end;
            let drawn = run.run.expansions.iter().any(|e| {
                let start = usize::try_from(e.off).unwrap_or(usize::MAX);
                let stop = start.saturating_add(usize::try_from(e.len).unwrap_or(0));
                start < end && at < stop
            });
            let (Ok(name), Ok(value)) = (
                String::from_utf8(field.name),
                String::from_utf8(field.value),
            ) else {
                continue;
            };
            let named_well = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
            if drawn && named_well && !value.is_empty() {
                out.push((format!("form:{name}"), value));
            }
        }
    }
}

fn distinct(values: &[&[u8]]) -> usize {
    values.iter().collect::<BTreeSet<_>>().len()
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(f64::total_cmp);
    match v.len() {
        0 => 0.0,
        n if n % 2 == 1 => v.get(n / 2).copied().unwrap_or(0.0),
        n => {
            (v.get(n / 2 - 1).copied().unwrap_or(0.0) + v.get(n / 2).copied().unwrap_or(0.0)) / 2.0
        }
    }
}

fn spread(v: &[f64]) -> f64 {
    let min = v.iter().copied().fold(f64::INFINITY, f64::min);
    let max = v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if v.is_empty() { 0.0 } else { max - min }
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

/// Longest decimal token read as a number (zero padding included).
const MAX_DECIMAL_LEN: usize = 64;

/// A decimal token as a number; zero padding is allowed (`00000000000000000054`).
fn parse_u64(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > MAX_DECIMAL_LEN || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let start = v
        .iter()
        .position(|&b| b != b'0')
        .unwrap_or(v.len().saturating_sub(1));
    let digits = v.get(start..)?;
    if digits.len() > 20 {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn length_class(obs: &[Obs<'_>]) -> Option<FieldClass> {
    let first = obs.first()?;
    match first.unit_meta {
        UnitMeta::ContentLength { .. } => {
            let ok = obs.iter().all(|o| match o.unit_meta {
                UnitMeta::ContentLength { body_len } => {
                    parse_u64(o.value).and_then(|n| usize::try_from(n).ok()) == Some(body_len)
                }
                _ => false,
            });
            ok.then(|| FieldClass::Length {
                of: "body".into(),
                base: 10,
            })
        }
        UnitMeta::ChunkSize { .. } => {
            let ok = obs.iter().all(|o| match o.unit_meta {
                UnitMeta::ChunkSize { data_len } => {
                    !o.value.is_empty()
                        && o.value.iter().all(u8::is_ascii_hexdigit)
                        && std::str::from_utf8(o.value)
                            .ok()
                            .and_then(|s| usize::from_str_radix(s, 16).ok())
                            == Some(data_len)
                }
                _ => false,
            });
            ok.then(|| FieldClass::Length {
                of: "chunk".into(),
                base: 16,
            })
        }
        UnitMeta::None => None,
    }
}

fn time_class(obs: &[Obs<'_>], tol: f64) -> Option<FieldClass> {
    let mut style = None;
    let mut offsets = Vec::with_capacity(obs.len());
    for o in obs {
        let d = find_dates(o.value)
            .into_iter()
            .find(|d| d.range == (0..o.value.len()))?;
        if *style.get_or_insert_with(|| d.style.clone()) != d.style {
            return None;
        }
        let off = if d.style.format == DateFormat::TimeOfDay {
            let now = o.t.rem_euclid(86_400.0);
            (d.seconds_of_day() as f64 - now + 43_200.0).rem_euclid(86_400.0) - 43_200.0
        } else {
            let date = d.unix(year_of(o.t))?;
            // A server may stamp its answer when it has the head (Apache) while the client
            // sends the rest later: that date is its clock read on time.
            match o.began {
                Some(b) if b < o.t - 0.5 && date < o.t && (date - b).abs() < o.t - date => date - b,
                _ => date - o.t,
            }
        };
        offsets.push(off);
    }
    let jitter = spread(&offsets);
    (jitter <= tol).then(|| FieldClass::Time {
        style: style.unwrap_or(crate::recognise::DateStyle {
            format: DateFormat::Imf,
            zone: None,
            weekday: false,
            seconds: false,
            frac_digits: 0,
            sep: None,
        }),
        offset_s: round3(median(&mut offsets)),
        jitter_s: round3(jitter),
    })
}

/// A date found inside a constant literal: a time field when, in every run, it equals the
/// response time plus the same offset (within `tol`) and that offset is small (at most
/// `max_abs_offset_s`). Catches `Date` headers of references captured within one second.
pub(crate) fn constant_date_class(
    d: &crate::recognise::DateMatch,
    times: &[f64],
    tol: f64,
    max_abs_offset_s: f64,
) -> Option<FieldClass> {
    let mut offsets = Vec::with_capacity(times.len());
    for &t in times {
        let off = if d.style.format == DateFormat::TimeOfDay {
            let now = t.rem_euclid(86_400.0);
            (d.seconds_of_day() as f64 - now + 43_200.0).rem_euclid(86_400.0) - 43_200.0
        } else {
            d.unix(year_of(t))? - t
        };
        offsets.push(off);
    }
    if offsets.is_empty() {
        return None;
    }
    let jitter = spread(&offsets);
    let med = median(&mut offsets);
    (jitter <= tol && med.abs() <= max_abs_offset_s).then(|| FieldClass::Time {
        style: d.style.clone(),
        offset_s: round3(med),
        jitter_s: round3(jitter),
    })
}

fn epoch_class(obs: &[Obs<'_>], tol: f64) -> Option<FieldClass> {
    let digits = obs.first()?.value.len();
    let (unit, scale) = match digits {
        9 | 10 => ("s", 1.0),
        12 | 13 => ("ms", 1e3),
        15 | 16 => ("us", 1e6),
        _ => return None,
    };
    let mut offsets = Vec::new();
    for o in obs {
        if o.value.len() != digits {
            return None;
        }
        let n = parse_u64(o.value)? as f64;
        offsets.push(n / scale - o.t);
    }
    let jitter = spread(&offsets);
    (jitter <= tol).then(|| FieldClass::Epoch {
        unit: unit.into(),
        digits,
        offset_s: round3(median(&mut offsets)),
        jitter_s: round3(jitter),
    })
}

fn source_rank(s: &str) -> usize {
    if s.starts_with("placeholder:") {
        0
    } else {
        match s {
            "target.host" => 1,
            "client.addr" => 2,
            "client.port" => 3,
            "target.addr" => 4,
            _ => 5,
        }
    }
}

fn client_class(obs: &[Obs<'_>], values: &[&[u8]]) -> Option<FieldClass> {
    let first = obs.first()?;
    if first.value.is_empty() {
        return None;
    }
    let mut cands: BTreeSet<(usize, String, Transform)> = BTreeSet::new();
    for (src, val) in sources(first.run, first.step) {
        for t in Transform::ALL {
            if t.distinct_for(&val) && t.apply(&val).as_bytes() == first.value {
                cands.insert((source_rank(&src), src.clone(), t));
            }
        }
    }
    for o in obs.iter().skip(1) {
        let srcs: HashMap<String, String> = sources(o.run, o.step).into_iter().collect();
        cands.retain(|(_, s, t)| {
            srcs.get(s)
                .is_some_and(|v| t.apply(v).as_bytes() == o.value)
        });
    }
    let (_, source, transform) = cands.into_iter().next()?;
    Some(FieldClass::Client {
        source,
        transform,
        confirmed: distinct(values) > 1,
    })
}

/// (fact key, transform) pairs under which `value` equals a fact of `meta`'s target.
pub fn fact_matches(meta: &CaptureMeta, value: &[u8]) -> BTreeSet<(Transform, String)> {
    let mut out = BTreeSet::new();
    if value.is_empty() {
        return out;
    }
    for (k, vs) in &meta.target.facts {
        for v in vs {
            for t in Transform::ALL {
                if t.distinct_for(v) && t.apply(v).as_bytes() == value {
                    out.insert((t, k.clone()));
                }
            }
        }
    }
    out
}

fn persona_class(obs: &[Obs<'_>]) -> Option<FieldClass> {
    let first = obs.first()?;
    let mut cands = fact_matches(first.meta, first.value);
    for o in obs.iter().skip(1) {
        let m = fact_matches(o.meta, o.value);
        cands.retain(|c| m.contains(c));
    }
    let mut it = cands.iter();
    let (transform, fact) = it.next()?.clone();
    let alternatives: Vec<String> = it.map(|(t, k)| format!("{k} ({t:?})")).collect();
    let by_variant: BTreeMap<&str, BTreeSet<&[u8]>> =
        obs.iter().fold(BTreeMap::new(), |mut m, o| {
            m.entry(o.meta.target.variant.as_str())
                .or_insert_with(BTreeSet::new)
                .insert(o.value);
            m
        });
    let all: BTreeSet<&[u8]> = by_variant.values().flatten().copied().collect();
    // The position of the value in a fact with several values, from the first observation.
    let index = first.meta.target.facts.get(&fact).and_then(|vs| {
        (vs.len() > 1)
            .then(|| {
                vs.iter()
                    .position(|v| transform.apply(v).as_bytes() == first.value)
            })
            .flatten()
    });
    Some(FieldClass::Persona {
        fact,
        transform,
        confirmed: by_variant.len() > 1 && all.len() > 1,
        alternatives,
        index,
    })
}

fn echo_class(obs: &[Obs<'_>]) -> Option<FieldClass> {
    let first = obs.first()?;
    if first.value.len() < 4 {
        return None;
    }
    let mut cands: Vec<&String> = first
        .earlier
        .iter()
        .filter(|(_, v)| v.as_slice() == first.value)
        .map(|(id, _)| id)
        .collect();
    for o in obs.iter().skip(1) {
        cands.retain(|id| {
            o.earlier
                .iter()
                .any(|(i, v)| i == *id && v.as_slice() == o.value)
        });
    }
    let field = (*cands.first()?).clone();
    Some(FieldClass::State {
        source: StateSource::Echo { field },
    })
}

fn elapsed_class(obs: &[Obs<'_>], tol: f64) -> Option<FieldClass> {
    if obs.len() < 3 {
        return None;
    }
    let pts: Vec<(f64, f64)> = obs
        .iter()
        .map(|o| parse_u64(o.value).map(|v| (o.t, v as f64)))
        .collect::<Option<_>>()?;
    let ts: Vec<f64> = pts.iter().map(|p| p.0).collect();
    if spread(&ts) < 2.0 {
        return None;
    }
    let n = pts.len() as f64;
    let mt = pts.iter().map(|p| p.0).sum::<f64>() / n;
    let mv = pts.iter().map(|p| p.1).sum::<f64>() / n;
    let cov: f64 = pts.iter().map(|p| (p.0 - mt) * (p.1 - mv)).sum();
    let var: f64 = pts.iter().map(|p| (p.0 - mt) * (p.0 - mt)).sum();
    if var <= 0.0 {
        return None;
    }
    let slope = cov / var;
    let intercept = mv - slope * mt;
    for unit in [1.0, 10.0, 100.0, 1000.0, 1e6] {
        if (slope / unit - 1.0).abs() <= 0.03 {
            let max_res = pts
                .iter()
                .map(|p| (p.1 - (intercept + slope * p.0)).abs())
                .fold(0.0, f64::max);
            if max_res <= (tol + 1.0) * unit {
                return Some(FieldClass::Elapsed {
                    per_second: unit,
                    origin_unix: round3(-intercept / slope),
                });
            }
        }
    }
    None
}

fn counter_class(obs: &[Obs<'_>]) -> Option<FieldClass> {
    if obs.len() < 3 {
        return None;
    }
    let mut by_cap: BTreeMap<usize, Vec<(u64, u64)>> = BTreeMap::new();
    for o in obs {
        let v = parse_u64(o.value)?;
        by_cap
            .entry(o.run.capture)
            .or_default()
            .push((o.run.run.seq, v));
    }
    let mut step_min = u64::MAX;
    let mut step_max = 0u64;
    let mut pairs = 0usize;
    for seq in by_cap.values_mut() {
        seq.sort_unstable();
        for w in seq.windows(2) {
            let (Some(a), Some(b)) = (w.first(), w.get(1)) else {
                continue;
            };
            if b.1 <= a.1 {
                return None;
            }
            let step = b.1 - a.1;
            let gap = b.0.saturating_sub(a.0).max(1);
            if step > gap.saturating_mul(16).saturating_add(16) {
                return None;
            }
            step_min = step_min.min(step);
            step_max = step_max.max(step);
            pairs += 1;
        }
    }
    if pairs < 2 {
        return None;
    }
    let len0 = obs.first().map_or(0, |o| o.value.len());
    let width = (len0 > 1
        && obs.iter().all(|o| o.value.len() == len0)
        && obs.iter().any(|o| o.value.first() == Some(&b'0')))
    .then_some(len0);
    Some(FieldClass::Counter {
        base: 10,
        width,
        step_min,
        step_max,
    })
}

fn varies_within_capture(obs: &[Obs<'_>]) -> bool {
    let mut first: HashMap<usize, &[u8]> = HashMap::new();
    for o in obs {
        match first.get(&o.run.capture) {
            Some(v) if *v != o.value => return true,
            Some(_) => {}
            None => {
                first.insert(o.run.capture, o.value);
            }
        }
    }
    false
}

/// Condition kinds under which the value was seen to change.
pub fn varies_with(obs: &[Obs<'_>]) -> Vec<ConditionKind> {
    let mut out = BTreeSet::new();
    if varies_within_capture(obs) {
        out.insert(ConditionKind::Immediate);
    }
    let base = obs.first().map(|o| o.value);
    for o in obs {
        if Some(o.value) != base && o.meta.condition.kind != ConditionKind::Immediate {
            out.insert(o.meta.condition.kind);
        }
    }
    let mut v: Vec<ConditionKind> = out.into_iter().collect();
    v.sort_by_key(|k| k.to_string());
    v
}

/// A value that contains a request value or a fact plus other bytes: a partial reflection the
/// analysis must not call random.
fn partial_reflection(obs: &[Obs<'_>]) -> Option<String> {
    let first = obs.first()?;
    let mut cands: Vec<String> = Vec::new();
    for (src, v) in sources(first.run, first.step) {
        if v.len() >= 4 && find(first.value, v.as_bytes()).is_some() {
            cands.push(src);
        }
    }
    for (k, v) in first.meta.target.fact_values() {
        if v.len() >= 4 && find(first.value, v.as_bytes()).is_some() {
            cands.push(format!("fact {k}"));
        }
    }
    cands.retain(|c| {
        obs.iter().skip(1).all(|o| {
            if let Some(k) = c.strip_prefix("fact ") {
                o.meta
                    .target
                    .facts
                    .get(k)
                    .is_some_and(|vs| vs.iter().any(|v| find(o.value, v.as_bytes()).is_some()))
            } else {
                sources(o.run, o.step)
                    .iter()
                    .any(|(s, v)| s == c && find(o.value, v.as_bytes()).is_some())
            }
        })
    });
    cands.into_iter().next()
}

fn random_class(obs: &[Obs<'_>], values: &[&[u8]]) -> Option<FieldClass> {
    if !varies_within_capture(obs) {
        return None;
    }
    let n = values.len();
    let d = distinct(values);
    if n >= 4 && d <= (n / 3).max(2) {
        let set: BTreeSet<&[u8]> = values.iter().copied().collect();
        return Some(FieldClass::Enumerated {
            values: set.into_iter().map(ByteString::from).collect(),
        });
    }
    let alphabet = Alphabet::of(values.iter().copied());
    let len_min = values.iter().map(|v| v.len()).min().unwrap_or(0);
    let len_max = values.iter().map(|v| v.len()).max().unwrap_or(0);
    let fixed: Vec<FixedChar> = fixed_positions(values, alphabet)
        .into_iter()
        .map(|(pos, byte)| FixedChar { pos, byte })
        .collect();
    let observed = shannon(values);
    let mean_len = values.iter().map(|v| v.len()).sum::<usize>() as f64 / n.max(1) as f64;
    Some(FieldClass::Random {
        alphabet,
        len_min,
        len_max,
        structure: Structure::of(values),
        entropy: Entropy {
            max_bits_per_char: round3((alphabet.size() as f64).log2()),
            observed_bits_per_char: round3(observed),
            estimated_bits: round3(observed * (mean_len - fixed.len() as f64).max(0.0)),
        },
        fixed,
        distinct: d,
        samples: n,
    })
}

fn state_condition_class(obs: &[Obs<'_>]) -> Option<FieldClass> {
    if varies_within_capture(obs) {
        return None;
    }
    let mut base: Option<&[u8]> = None;
    let mut by_label: BTreeMap<String, ByteString> = BTreeMap::new();
    let mut state_differs = false;
    for o in obs {
        if o.meta.condition.kind == ConditionKind::State {
            by_label.insert(o.meta.condition.label.clone(), ByteString::from(o.value));
        } else {
            match base {
                Some(b) if b != o.value => return None,
                _ => base = Some(o.value),
            }
        }
    }
    if let Some(b) = base {
        state_differs = by_label.values().any(|v| v.as_bytes() != b);
        by_label.insert("(baseline)".into(), ByteString::from(b));
    }
    (state_differs || (base.is_none() && by_label.len() > 1)).then_some(FieldClass::State {
        source: StateSource::Condition { by_label },
    })
}

fn unclassified(obs: &[Obs<'_>]) -> FieldClass {
    if let Some(src) = partial_reflection(obs) {
        return FieldClass::Unclassified {
            reason: format!("contains {src} together with other varying bytes"),
            hint:
                "a partial reflection or a derived value; widen the probe variation or explain it"
                    .into(),
        };
    }
    let kinds = varies_with(obs);
    let names: Vec<String> = kinds.iter().map(ToString::to_string).collect();
    let hint = if kinds.contains(&ConditionKind::PersonaVariant) {
        "differs between reference instances but matches no persona fact: add the fact to target.yaml (any encoding is tried) or explain it as per-instance"
    } else if kinds.contains(&ConditionKind::TimeShift) {
        "changes only across time shifts: boot- or period-scoped value; capture more time shifts or explain it"
    } else if kinds.contains(&ConditionKind::ClientVariant) {
        "changes with the client (address or TLS hello) without reflecting it: derived from client data; explain it"
    } else {
        "explain it or add captures that isolate its cause"
    };
    FieldClass::Unclassified {
        reason: format!(
            "constant within each capture, differs across captures ({})",
            names.join(", ")
        ),
        hint: hint.into(),
    }
}

/// Classifies a field from its observations (one per reference run where it is present).
pub fn classify(obs: &[Obs<'_>], opts: &ClassifyOptions) -> FieldClass {
    let values: Vec<&[u8]> = obs.iter().map(|o| o.value).collect();
    if obs.is_empty() {
        return FieldClass::Unclassified {
            reason: "no observation".into(),
            hint: String::new(),
        };
    }
    let tol = opts.time_tolerance_s;
    let partial = random_class_guard(obs);
    length_class(obs)
        .or_else(|| time_class(obs, tol))
        .or_else(|| epoch_class(obs, tol))
        .or_else(|| client_class(obs, &values))
        .or_else(|| persona_class(obs))
        .or_else(|| echo_class(obs))
        .or_else(|| elapsed_class(obs, tol))
        .or_else(|| counter_class(obs))
        .or_else(|| {
            if partial {
                None
            } else {
                random_class(obs, &values)
            }
        })
        .or_else(|| state_condition_class(obs))
        .unwrap_or_else(|| unclassified(obs))
}

fn random_class_guard(obs: &[Obs<'_>]) -> bool {
    partial_reflection(obs).is_some()
}

#[cfg(test)]
mod tests {
    use super::parse_u64;

    #[test]
    fn decimal_tokens_may_be_zero_padded() {
        assert_eq!(parse_u64(b"00000000000000000054"), Some(54));
        assert_eq!(parse_u64(b"0000"), Some(0));
        assert_eq!(parse_u64(b"18446744073709551615"), Some(u64::MAX));
        assert_eq!(parse_u64(b"18446744073709551616"), None);
        assert_eq!(parse_u64(b"123456789012345678901"), None);
        assert_eq!(parse_u64(&[b'0'; 65]), None);
        assert_eq!(parse_u64(b""), None);
        assert_eq!(parse_u64(b"12a"), None);
    }
}
