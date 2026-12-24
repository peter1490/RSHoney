//! Variability analysis (docs/03 §4.3): segment every reference response, align the segments
//! across runs and conditions, induce templates, and classify every varying field. Anything
//! that cannot be classified becomes an [`Issue`]; unexplained issues fail the analysis.

pub mod classify;
pub mod model;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use crate::align::align;
use crate::analysis::classify::{ClassifyOptions, Obs, classify, sources, varies_with};
use crate::analysis::model::{
    ANALYSIS_SCHEMA, Analysis, CaptureSummary, Explanation, Field, FieldClass, Issue, IssueKind,
    MessageModel, OutcomeModel, ProbeModel, ResponseModel, SegmentModel, TPart, Verdict,
};
use crate::capture::model::{ConditionKind, OutcomeKind, Party};
use crate::capture::view::{Captures, RunView};
use crate::corpus::TransportKind;
use crate::error::LabError;
use crate::recognise::{Alphabet, Transform, find_dates};
use crate::segment::{
    Framing, Message, Protocol, SegmentOptions, Segmented, UnitMeta, looks_text, segment,
};
use crate::template::{Induced, Part, induce, widen};
use crate::util::{ByteString, escape_bytes, find_all, is_alnum};

/// A value slot as fields hold it: step, message and the value of every run.
type Held<'a> = (usize, String, Vec<Option<&'a [u8]>>);

/// Values produced per run (field id, bytes), used for state echo detection.
type RunValues = Vec<Vec<(String, Vec<u8>)>>;

/// A date constant across runs is bound as a time field only when it is this close to the
/// response time (a `Last-Modified` weeks old stays a literal).
const MAX_CONSTANT_DATE_OFFSET_S: f64 = 120.0;

/// Options of [`analyze`].
#[derive(Clone, Debug)]
pub struct AnalyzeOptions {
    pub classify: ClassifyOptions,
    pub explanations: Vec<Explanation>,
    /// Examples kept per field.
    pub max_examples: usize,
    /// Window size for binary generic responses of constant length.
    pub window: usize,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            classify: ClassifyOptions::default(),
            explanations: Vec::new(),
            max_examples: 5,
            window: 16,
        }
    }
}

/// A segment value in one run.
#[derive(Clone, Copy, Debug)]
struct SegVal<'a> {
    value: &'a [u8],
    meta: UnitMeta,
}

struct Analyzer<'a> {
    caps: &'a Captures,
    opts: &'a AnalyzeOptions,
    fields: Vec<Field>,
    issues: Vec<Issue>,
    constant_segments: usize,
    responses: usize,
}

/// Per-response context.
struct Resp<'a, 'b> {
    probe: &'b str,
    step: usize,
    runs: &'b [&'a RunView],
    /// Earlier field values per run (index in `runs`).
    earlier: &'b [Vec<(String, Vec<u8>)>],
    /// Field values of this response per run, collected for later steps.
    produced: Vec<Vec<(String, Vec<u8>)>>,
}

fn same_span_widen(ind: &mut Induced, k: usize, spans: Vec<Range<usize>>) -> Option<usize> {
    let grows = spans.iter().enumerate().any(|(j, s)| *s != ind.span(j, k));
    if !grows {
        return None;
    }
    widen(ind, &spans)
}

fn contains(outer: &Range<usize>, inner: &Range<usize>) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

fn token_bounded(hay: &[u8], at: usize, len: usize) -> bool {
    let before = at.checked_sub(1).and_then(|i| hay.get(i)).copied();
    let after = hay.get(at + len).copied();
    let edge_alnum_start = hay.get(at).copied().is_some_and(is_alnum);
    let edge_alnum_end = at
        .checked_add(len)
        .and_then(|e| e.checked_sub(1))
        .and_then(|i| hay.get(i))
        .copied()
        .is_some_and(is_alnum);
    !(edge_alnum_start && before.is_some_and(is_alnum))
        && !(edge_alnum_end && after.is_some_and(is_alnum))
}

impl<'a> Analyzer<'a> {
    fn issue(&mut self, issue: Issue) {
        self.issues.push(issue);
    }

    /// Widens slot `k` to a date that contains it in every value.
    fn widen_date(ind: &mut Induced, k: usize, vals: &[&[u8]]) -> Option<usize> {
        let mut spans = Vec::with_capacity(vals.len());
        for (j, v) in vals.iter().enumerate() {
            let s = ind.span(j, k);
            if s.is_empty() {
                return None;
            }
            let d = find_dates(v).into_iter().find(|d| contains(&d.range, &s))?;
            spans.push(d.range);
        }
        same_span_widen(ind, k, spans)
    }

    /// Widens slot `k` to an occurrence of the same named string in every value.
    fn widen_named(
        ind: &mut Induced,
        k: usize,
        vals: &[&[u8]],
        names: &[BTreeMap<String, Vec<String>>],
    ) -> Option<usize> {
        let first = names.first()?;
        for name in first.keys() {
            let mut spans = Vec::with_capacity(vals.len());
            for (j, v) in vals.iter().enumerate() {
                let s = ind.span(j, k);
                if s.is_empty() {
                    break;
                }
                let found = names.get(j).and_then(|m| m.get(name)).and_then(|needles| {
                    needles.iter().find_map(|n| {
                        if n.len() < 2 {
                            return None;
                        }
                        find_all(v, n.as_bytes())
                            .into_iter()
                            .map(|at| at..at + n.len())
                            .find(|r| contains(r, &s))
                    })
                });
                match found {
                    Some(r) => spans.push(r),
                    None => break,
                }
            }
            if spans.len() == vals.len()
                && let Some(nk) = same_span_widen(ind, k, spans)
            {
                return Some(nk);
            }
        }
        None
    }

    /// Persona facts of each run under every transform: name `fact:<key>:<transform>`.
    fn fact_names(&self, runs: &[&RunView]) -> Vec<BTreeMap<String, Vec<String>>> {
        runs.iter()
            .map(|r| {
                let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
                if let Some(meta) = self.caps.meta.get(r.capture) {
                    for (k, vs) in &meta.target.facts {
                        for v in vs {
                            for t in Transform::ALL {
                                if t.distinct_for(v) {
                                    m.entry(format!("fact:{k}:{t:?}"))
                                        .or_default()
                                        .push(t.apply(v));
                                }
                            }
                        }
                    }
                }
                m
            })
            .collect()
    }

    fn source_names(runs: &[&RunView], step: usize) -> Vec<BTreeMap<String, Vec<String>>> {
        runs.iter()
            .map(|r| {
                let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for (s, v) in sources(r, step) {
                    for t in Transform::ALL {
                        if t.distinct_for(&v) {
                            m.entry(format!("{s}:{t:?}")).or_default().push(t.apply(&v));
                        }
                    }
                }
                m
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn register(
        &mut self,
        rc: &mut Resp<'a, '_>,
        key: &str,
        n: usize,
        class: FieldClass,
        present: &[usize],
        vals: &[&[u8]],
        obs_varies: Vec<ConditionKind>,
    ) -> String {
        let id = format!("{}/{}/{}/{}", rc.probe, rc.step, key, n);
        let mut examples: Vec<ByteString> = Vec::new();
        for v in vals {
            let b = ByteString::from(*v);
            if !examples.contains(&b) && examples.len() < self.opts.max_examples {
                examples.push(b);
            }
        }
        if let FieldClass::Unclassified { reason, hint } = &class {
            self.issue(Issue {
                kind: IssueKind::UnclassifiedField,
                probe: rc.probe.to_owned(),
                step: Some(rc.step),
                segment: Some(key.to_owned()),
                field: Some(id.clone()),
                reason: reason.clone(),
                hint: hint.clone(),
                examples: examples.clone(),
                explained: None,
            });
        }
        for (j, &ri) in present.iter().enumerate() {
            if let (Some(out), Some(v)) = (rc.produced.get_mut(ri), vals.get(j)) {
                out.push((id.clone(), v.to_vec()));
            }
        }
        self.fields.push(Field {
            id: id.clone(),
            probe: rc.probe.to_owned(),
            step: rc.step,
            segment: key.to_owned(),
            class,
            samples: vals.len(),
            len_min: vals.iter().map(|v| v.len()).min().unwrap_or(0),
            len_max: vals.iter().map(|v| v.len()).max().unwrap_or(0),
            alphabet: Alphabet::of(vals.iter().copied()),
            varies_with: obs_varies,
            examples,
            same_as: None,
        });
        id
    }

    /// Links the fields of one probe that hold one value of the server (see
    /// [`Field::same_as`]). `values`: per run, every field's value.
    fn link_equal_fields(&mut self, values: &RunValues) {
        let mut order: Vec<&str> = Vec::new();
        let mut by_field: HashMap<&str, Vec<Option<&[u8]>>> = HashMap::new();
        for (ri, run) in values.iter().enumerate() {
            for (id, v) in run {
                let slot = by_field.entry(id.as_str()).or_insert_with(|| {
                    order.push(id.as_str());
                    vec![None; values.len()]
                });
                if let Some(s) = slot.get_mut(ri) {
                    *s = Some(v.as_slice());
                }
            }
        }
        let at: HashMap<String, usize> = self
            .fields
            .iter()
            .enumerate()
            .map(|(i, f)| (f.id.clone(), i))
            .collect();
        // (step, message, values by run) → the first field that holds them.
        let mut first: HashMap<Held<'_>, &str> = HashMap::new();
        for id in order {
            let (Some(vals), Some(&i)) = (by_field.get(id), at.get(id)) else {
                continue;
            };
            let Some(f) = self.fields.get_mut(i) else {
                continue;
            };
            // Values the server draws or computes: request values, persona facts and lengths
            // are equal for their own reasons, which do not hold in another instance.
            let drawn = matches!(
                f.class,
                FieldClass::Random { .. }
                    | FieldClass::Enumerated { .. }
                    | FieldClass::Counter { .. }
                    | FieldClass::Time { .. }
                    | FieldClass::Epoch { .. }
                    | FieldClass::Elapsed { .. }
            );
            let present = vals.iter().flatten().count();
            let distinct = vals.iter().flatten().collect::<BTreeSet<_>>().len();
            if !drawn || present < 2 || distinct < 2 {
                continue;
            }
            let message = f.segment.split('/').next().unwrap_or_default().to_owned();
            match first.entry((f.step, message, vals.clone())) {
                std::collections::hash_map::Entry::Occupied(e) => {
                    f.same_as = Some((*e.get()).to_owned());
                }
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(id);
                }
            }
        }
    }

    /// Splits literal parts around persona facts and request values that every run shares,
    /// so the compiler binds them instead of hard-coding them. Returns (part index, class).
    fn bind_literals(
        &self,
        ind: &mut Induced,
        runs: &[&RunView],
        step: usize,
    ) -> Vec<(usize, FieldClass)> {
        let Some(first) = runs.first() else {
            return Vec::new();
        };
        let Some(meta0) = self.caps.meta.get(first.capture) else {
            return Vec::new();
        };
        // Candidate needles common to every run: (needle, class, priority).
        let mut needles: Vec<(String, FieldClass, usize)> = Vec::new();
        for (k, vs) in &meta0.target.facts {
            for v in vs {
                for t in [Transform::Identity, Transform::Lower, Transform::Upper] {
                    if !t.distinct_for(v) {
                        continue;
                    }
                    let needle = t.apply(v);
                    if needle.len() < 4 {
                        continue;
                    }
                    let everywhere = runs.iter().all(|r| {
                        self.caps
                            .meta
                            .get(r.capture)
                            .and_then(|m| m.target.facts.get(k))
                            .is_some_and(|fv| fv.iter().any(|x| t.apply(x) == needle))
                    });
                    if everywhere {
                        let index = (vs.len() > 1)
                            .then(|| vs.iter().position(|x| t.apply(x) == needle))
                            .flatten();
                        needles.push((
                            needle,
                            FieldClass::Persona {
                                fact: k.clone(),
                                transform: t,
                                confirmed: false,
                                alternatives: Vec::new(),
                                index,
                            },
                            1,
                        ));
                    }
                }
            }
        }
        let first_sources: Vec<(String, String)> = sources(first, step);
        for (src, v) in first_sources {
            if src.starts_with("placeholder:") || src.ends_with(".port") {
                continue;
            }
            // A form field is sent to see what the server says about it: its value is read
            // back even when short, and before the persona fact it may also be.
            let form = src.starts_with("form:");
            let min = if form {
                3
            } else if src == "target.host" {
                4
            } else {
                7
            };
            if v.len() < min {
                continue;
            }
            let everywhere = runs
                .iter()
                .all(|r| sources(r, step).iter().any(|(s, x)| *s == src && *x == v));
            if everywhere {
                let prio = if form {
                    0
                } else if src == "target.host" {
                    2
                } else {
                    3
                };
                needles.push((
                    v,
                    FieldClass::Client {
                        source: src,
                        transform: Transform::Identity,
                        confirmed: false,
                    },
                    prio,
                ));
            }
        }
        let times: Vec<f64> = runs.iter().map(|r| r.response_unix(step)).collect();
        let tol = self.opts.classify.time_tolerance_s;
        let mut bound = Vec::new();
        let mut k = 0usize;
        while k < ind.parts.len() {
            let Some(Part::Lit(lit)) = ind.parts.get(k).cloned() else {
                k += 1;
                continue;
            };
            // Leftmost, then longest, then highest priority.
            let mut best: Option<(usize, usize, usize, usize)> = None; // (at, len, prio, idx)
            for (i, (needle, _, prio)) in needles.iter().enumerate() {
                for at in find_all(&lit, needle.as_bytes()) {
                    if !token_bounded(&lit, at, needle.len()) {
                        continue;
                    }
                    let cand = (at, needle.len(), *prio, i);
                    best = match best {
                        None => Some(cand),
                        Some(b) => {
                            let better = cand.0 < b.0
                                || (cand.0 == b.0
                                    && (cand.1 > b.1 || (cand.1 == b.1 && cand.2 < b.2)));
                            Some(if better { cand } else { b })
                        }
                    };
                    break;
                }
            }
            // A date generated at response time, constant only because the runs fell within
            // the same second.
            let date = find_dates(&lit).into_iter().find_map(|d| {
                classify::constant_date_class(&d, &times, tol, MAX_CONSTANT_DATE_OFFSET_S)
                    .map(|c| (d.range.start, d.range.len(), c))
            });
            let chosen = match (best, date) {
                (Some(b), Some((dat, _, _))) if b.0 < dat => {
                    Some((b.0, b.1, needles.get(b.3).map(|n| n.1.clone())))
                }
                (_, Some((dat, dlen, c))) => Some((dat, dlen, Some(c))),
                (Some(b), None) => Some((b.0, b.1, needles.get(b.3).map(|n| n.1.clone()))),
                (None, None) => None,
            };
            let Some((at, len, Some(class))) = chosen else {
                k += 1;
                continue;
            };
            let mut alternatives = Vec::new();
            for (needle, class, _) in &needles {
                if needle.len() == len && lit.get(at..at + len) == Some(needle.as_bytes()) {
                    alternatives.push(class.describe());
                }
            }
            let mut class = class;
            if let FieldClass::Persona {
                alternatives: alts, ..
            } = &mut class
            {
                *alts = alternatives.into_iter().skip(1).collect();
            }
            // Split part k into prefix, slot, suffix.
            let prefix = lit.get(..at).unwrap_or(&[]).to_vec();
            let suffix = lit.get(at + len..).unwrap_or(&[]).to_vec();
            let mut new_parts = Vec::new();
            let mut new_spans: Vec<Vec<Range<usize>>> = vec![Vec::new(); ind.layouts.len()];
            for (j, spans) in new_spans.iter_mut().enumerate() {
                let s = ind.span(j, k);
                if !prefix.is_empty() {
                    spans.push(s.start..s.start + at);
                }
                spans.push(s.start + at..s.start + at + len);
                if !suffix.is_empty() {
                    spans.push(s.start + at + len..s.end);
                }
            }
            if !prefix.is_empty() {
                new_parts.push(Part::Lit(prefix.clone()));
            }
            new_parts.push(Part::Slot);
            let slot_at = k + usize::from(!prefix.is_empty());
            if !suffix.is_empty() {
                new_parts.push(Part::Lit(suffix));
            }
            let added = new_parts.len();
            ind.parts.splice(k..=k, new_parts);
            for (layout, spans) in ind.layouts.iter_mut().zip(new_spans) {
                if k < layout.len() {
                    layout.splice(k..=k, spans);
                }
            }
            bound.push((slot_at, class));
            k += added.saturating_sub(1);
        }
        bound
    }

    fn segment_model(
        &mut self,
        rc: &mut Resp<'a, '_>,
        key: &str,
        vals_per_run: &[Option<SegVal<'_>>],
    ) -> SegmentModel {
        self.segment_model_with(rc, key, vals_per_run, false)
    }

    /// `modelled`: absence in some runs is modelled by the message (observed header sequences,
    /// observed body shapes), so it raises no presence issue.
    fn segment_model_with(
        &mut self,
        rc: &mut Resp<'a, '_>,
        key: &str,
        vals_per_run: &[Option<SegVal<'_>>],
        modelled: bool,
    ) -> SegmentModel {
        let present: Vec<usize> = vals_per_run
            .iter()
            .enumerate()
            .filter(|(_, v)| v.is_some())
            .map(|(i, _)| i)
            .collect();
        let optional = present.len() < vals_per_run.len();
        let vals: Vec<SegVal<'_>> = vals_per_run.iter().flatten().copied().collect();
        if optional && !modelled {
            let mut examples = Vec::new();
            if let Some(v) = vals.first() {
                examples.push(ByteString::from(v.value));
            }
            self.issue(Issue {
                kind: IssueKind::Presence,
                probe: rc.probe.to_owned(),
                step: Some(rc.step),
                segment: Some(key.to_owned()),
                field: None,
                reason: format!(
                    "present in {} of {} reference runs",
                    present.len(),
                    vals_per_run.len()
                ),
                hint: "state, load balancing or a race; add state captures or explain it".into(),
                examples,
                explained: None,
            });
        }
        let raw: Vec<&[u8]> = vals.iter().map(|v| v.value).collect();
        let runs: Vec<&RunView> = present
            .iter()
            .filter_map(|&i| rc.runs.get(i).copied())
            .collect();
        let mut ind = induce(&raw);
        let fact_names = self.fact_names(&runs);
        let source_names = Self::source_names(&runs, rc.step);
        let mut template = Vec::new();
        let mut n = 0usize;
        let mut k = 0usize;
        // Recognisers may widen slots; then classify each slot.
        while k < ind.parts.len() {
            if matches!(ind.parts.get(k), Some(Part::Slot)) {
                if let Some(nk) = Self::widen_date(&mut ind, k, &raw) {
                    k = nk;
                } else if let Some(nk) = Self::widen_named(&mut ind, k, &raw, &fact_names) {
                    k = nk;
                } else if let Some(nk) = Self::widen_named(&mut ind, k, &raw, &source_names) {
                    k = nk;
                }
            }
            k += 1;
        }
        let bound = self.bind_literals(&mut ind, &runs, rc.step);
        let bound_at: HashMap<usize, FieldClass> = bound.into_iter().collect();
        for (k, part) in ind.parts.clone().iter().enumerate() {
            match part {
                Part::Lit(b) => template.push(TPart::Lit(ByteString::from(b.as_slice()))),
                Part::Slot => {
                    let field_vals: Vec<&[u8]> = raw
                        .iter()
                        .enumerate()
                        .map(|(j, v)| v.get(ind.span(j, k)).unwrap_or(&[]))
                        .collect();
                    let obs: Vec<Obs<'_>> = present
                        .iter()
                        .enumerate()
                        .filter_map(|(j, &ri)| {
                            let run = *rc.runs.get(ri)?;
                            let meta = self.caps.meta.get(run.capture)?;
                            let whole = vals.get(j)?;
                            let span = ind.span(j, k);
                            let unit_meta = if span == (0..whole.value.len())
                                || matches!(
                                    whole.meta,
                                    UnitMeta::ContentLength { .. } | UnitMeta::ChunkSize { .. }
                                ) {
                                whole.meta
                            } else {
                                UnitMeta::None
                            };
                            Some(Obs {
                                value: field_vals.get(j).copied().unwrap_or(&[]),
                                run,
                                meta,
                                step: rc.step,
                                t: run.response_unix(rc.step),
                                began: run.first_request_unix(rc.step),
                                unit_meta,
                                earlier: rc.earlier.get(ri).map_or(&[], Vec::as_slice),
                            })
                        })
                        .collect();
                    let class = match bound_at.get(&k) {
                        Some(c) => c.clone(),
                        None => classify(&obs, &self.opts.classify),
                    };
                    let vw = varies_with(&obs);
                    let id = self.register(rc, key, n, class, &present, &field_vals, vw);
                    n += 1;
                    template.push(TPart::Field(id));
                }
            }
        }
        if template.iter().all(|p| matches!(p, TPart::Lit(_))) {
            self.constant_segments += 1;
        }
        SegmentModel {
            key: key.to_owned(),
            optional,
            template,
        }
    }

    fn analyze_message(
        &mut self,
        rc: &mut Resp<'a, '_>,
        i: usize,
        datas: &[&[u8]],
        msgs: &[&Message],
    ) -> MessageModel {
        let n = msgs.len();
        let slice = |r: usize, range: &Range<usize>| -> &[u8] {
            datas
                .get(r)
                .and_then(|d| d.get(range.clone()))
                .unwrap_or(&[])
        };
        let mut head = Vec::new();
        let http = msgs.iter().any(|m| m.status.is_some());
        let mut header_order = Vec::new();
        let mut header_orders: Vec<Vec<ByteString>> = Vec::new();
        if http {
            let status: Vec<Option<SegVal<'_>>> = (0..n)
                .map(|r| {
                    msgs.get(r).and_then(|m| m.status.as_ref()).map(|u| SegVal {
                        value: slice(r, &u.range),
                        meta: u.meta,
                    })
                })
                .collect();
            head.push(self.segment_model(rc, &format!("m{i}/status"), &status));
            // Header keys: lower-case name and occurrence.
            let mut keys: Vec<String> = Vec::new();
            let mut per_run: Vec<HashMap<String, SegVal<'_>>> = Vec::new();
            let mut orders: Vec<Vec<Vec<u8>>> = Vec::new();
            for (r, m) in msgs.iter().enumerate() {
                let mut occ: HashMap<Vec<u8>, usize> = HashMap::new();
                let mut map = HashMap::new();
                let mut order = Vec::new();
                for (name, u) in &m.headers {
                    let lname = name.to_ascii_lowercase();
                    let c = occ.entry(lname.clone()).or_insert(0);
                    let key = format!("m{i}/h/{}/{}", String::from_utf8_lossy(&lname), c);
                    *c += 1;
                    if !keys.contains(&key) {
                        keys.push(key.clone());
                    }
                    map.insert(
                        key,
                        SegVal {
                            value: slice(r, &u.range),
                            meta: u.meta,
                        },
                    );
                    order.push(name.clone());
                }
                per_run.push(map);
                orders.push(order);
            }
            if let Some(o0) = orders.first() {
                header_order = o0.iter().map(|n| ByteString::from(n.as_slice())).collect();
                // Header sequences that vary between runs are modelled: the candidate must show
                // one of the observed sequences.
                let mut seen: Vec<&Vec<Vec<u8>>> = Vec::new();
                for o in &orders {
                    if !seen.contains(&o) {
                        seen.push(o);
                    }
                }
                if seen.len() > 1 {
                    header_orders = seen
                        .iter()
                        .take(MAX_SHAPES)
                        .map(|o| o.iter().map(|n| ByteString::from(n.as_slice())).collect())
                        .collect();
                    if seen.len() > MAX_SHAPES {
                        self.issue(Issue {
                            kind: IssueKind::HeaderOrder,
                            probe: rc.probe.to_owned(),
                            step: Some(rc.step),
                            segment: Some(format!("m{i}/headers")),
                            field: None,
                            reason: format!(
                                "{} different header sequences (at most {MAX_SHAPES} are modelled)",
                                seen.len()
                            ),
                            hint: "header order or casing varies between almost every reference run; explain it".into(),
                            examples: Vec::new(),
                            explained: None,
                        });
                    }
                }
            }
            let modelled = !header_orders.is_empty() && header_orders.len() <= MAX_SHAPES;
            for key in keys {
                let vals: Vec<Option<SegVal<'_>>> =
                    per_run.iter().map(|m| m.get(&key).copied()).collect();
                head.push(self.segment_model_with(rc, &key, &vals, modelled));
            }
            let eoh: Vec<Option<SegVal<'_>>> = (0..n)
                .map(|r| {
                    msgs.get(r).and_then(|m| m.eoh.as_ref()).map(|u| SegVal {
                        value: slice(r, &u.range),
                        meta: u.meta,
                    })
                })
                .collect();
            if eoh.iter().any(Option::is_some) {
                head.push(self.segment_model(rc, &format!("m{i}/eoh"), &eoh));
            }
        }
        // Body: sequence alignment of units.
        let units: Vec<Vec<&[u8]>> = msgs
            .iter()
            .enumerate()
            .map(|(r, m)| m.body.iter().map(|u| slice(r, &u.range)).collect())
            .collect();
        let rows = align(&units);
        let mut body = Vec::new();
        // Rows present per run, for the observed body shapes.
        let mut present: Vec<Vec<usize>> = vec![Vec::new(); msgs.len()];
        for (ri, row) in rows.into_iter().enumerate() {
            let vals: Vec<Option<SegVal<'_>>> = row
                .per_run
                .iter()
                .enumerate()
                .map(|(r, ur)| {
                    let m = msgs.get(r)?;
                    if ur.is_empty() {
                        let at = m
                            .body
                            .get(ur.start)
                            .map(|u| u.range.start)
                            .or_else(|| m.body.last().map(|u| u.range.end))
                            .unwrap_or(0);
                        return Some(SegVal {
                            value: slice(r, &(at..at)),
                            meta: UnitMeta::None,
                        });
                    }
                    let a = m.body.get(ur.start)?;
                    let b = m.body.get(ur.end - 1)?;
                    let meta = if ur.len() == 1 {
                        a.meta
                    } else {
                        UnitMeta::None
                    };
                    Some(SegVal {
                        value: slice(r, &(a.range.start..b.range.end)),
                        meta,
                    })
                })
                .collect();
            for (r, v) in vals.iter().enumerate() {
                if v.is_some()
                    && let Some(p) = present.get_mut(r)
                {
                    p.push(ri);
                }
            }
            body.push(self.segment_model_with(rc, &format!("m{i}/b{}", row.key), &vals, true));
        }
        // Optional body rows are modelled as the shapes the runs showed.
        let mut body_variants: Vec<Vec<usize>> = Vec::new();
        if present.iter().any(|p| p.len() < body.len()) {
            for p in &present {
                if !body_variants.contains(p) {
                    body_variants.push(p.clone());
                }
            }
            if body_variants.len() > MAX_SHAPES {
                self.issue(Issue {
                    kind: IssueKind::Presence,
                    probe: rc.probe.to_owned(),
                    step: Some(rc.step),
                    segment: Some(format!("m{i}/body")),
                    field: None,
                    reason: format!(
                        "{} different body shapes (rows present in some runs only; at most {MAX_SHAPES} are modelled)",
                        body_variants.len()
                    ),
                    hint: "state, load balancing or a race; add state captures or explain it".into(),
                    examples: Vec::new(),
                    explained: None,
                });
                body_variants.truncate(MAX_SHAPES);
            }
        }
        let framing = msgs.first().map_or(Framing::None, |m| m.framing);
        MessageModel {
            framing,
            header_order,
            head,
            body,
            header_orders,
            body_variants,
        }
    }

    fn analyze_response(
        &mut self,
        probe: &str,
        step: usize,
        transport: TransportKind,
        runs: &[&'a RunView],
        earlier: &[Vec<(String, Vec<u8>)>],
    ) -> (ResponseModel, RunValues) {
        self.responses += 1;
        let datas: Vec<&[u8]> = runs.iter().map(|r| r.step_rx(step)).collect();
        let base_opts = |r: &RunView| SegmentOptions {
            datagrams: (transport == TransportKind::Udp).then(|| r.chunk_ranges(step)),
            bodiless: crate::compiler::request::bodiless_in_step(r, step),
            ..SegmentOptions::default()
        };
        let mut segs: Vec<Segmented> = runs
            .iter()
            .zip(&datas)
            .map(|(r, d)| segment(d, &base_opts(r)))
            .collect();
        let all_generic = segs.iter().all(|s| s.protocol == Protocol::Generic);
        let len0 = datas.first().map_or(0, |d| d.len());
        let window = (all_generic
            && datas.iter().any(|d| !looks_text(d))
            && datas.iter().all(|d| d.len() == len0)
            && len0 > self.opts.window)
            .then_some(self.opts.window);
        let protos: BTreeSet<String> = segs.iter().map(|s| format!("{:?}", s.protocol)).collect();
        let counts: BTreeSet<usize> = segs.iter().map(|s| s.messages.len()).collect();
        let mut force_generic = false;
        if protos.len() > 1 || counts.len() > 1 {
            force_generic = true;
            self.issue(Issue {
                kind: IssueKind::Structure,
                probe: probe.to_owned(),
                step: Some(step),
                segment: None,
                field: None,
                reason: format!(
                    "responses differ in structure: protocols {:?}, message counts {:?}",
                    protos, counts
                ),
                hint: "the reference does not answer this probe the same way every time; check \
                       outcomes and errors, or explain it"
                    .into(),
                examples: datas
                    .iter()
                    .take(3)
                    .map(|d| ByteString::from(escape_bytes(d, 120).as_str()))
                    .collect(),
                explained: None,
            });
        }
        if window.is_some() || force_generic {
            segs = runs
                .iter()
                .zip(&datas)
                .map(|(r, d)| {
                    let mut o = base_opts(r);
                    o.window = window;
                    o.force_generic = force_generic;
                    let s = segment(d, &o);
                    if s.protocol == Protocol::Empty && force_generic {
                        Segmented {
                            protocol: Protocol::Generic,
                            messages: vec![Message {
                                status: None,
                                headers: Vec::new(),
                                eoh: None,
                                body: Vec::new(),
                                framing: Framing::None,
                            }],
                        }
                    } else {
                        s
                    }
                })
                .collect();
        }
        let protocol = segs.first().map_or(Protocol::Empty, |s| s.protocol);
        let mut rc = Resp {
            probe,
            step,
            runs,
            earlier,
            produced: vec![Vec::new(); runs.len()],
        };
        let n_msgs = segs.iter().map(|s| s.messages.len()).min().unwrap_or(0);
        let mut messages = Vec::new();
        for i in 0..n_msgs {
            let msgs: Vec<&Message> = segs.iter().filter_map(|s| s.messages.get(i)).collect();
            messages.push(self.analyze_message(&mut rc, i, &datas, &msgs));
        }
        let response_us = runs
            .iter()
            .filter_map(|r| r.run.step(step).and_then(|s| s.response_us))
            .collect();
        (
            ResponseModel {
                step,
                protocol,
                window,
                messages,
                response_us,
            },
            rc.produced,
        )
    }
}

fn outcome_model(runs: &[&RunView]) -> OutcomeModel {
    let mut counts: BTreeMap<(String, String), (usize, OutcomeKind, Party)> = BTreeMap::new();
    for r in runs {
        let o = &r.run.outcome;
        let e = counts
            .entry((format!("{:?}", o.kind), format!("{:?}", o.by)))
            .or_insert((0, o.kind, o.by));
        e.0 += 1;
    }
    let consistent = counts.len() <= 1;
    let (kind, by) = counts
        .values()
        .max_by_key(|v| v.0)
        .map_or((OutcomeKind::Open, Party::None), |v| (v.1, v.2));
    OutcomeModel {
        kind,
        by,
        consistent,
    }
}

/// Most header sequences or body shapes of one message that are modelled; more is an issue.
pub const MAX_SHAPES: usize = 16;

/// Runs the variability analysis over loaded reference captures.
pub fn analyze(caps: &Captures, opts: &AnalyzeOptions) -> Result<Analysis, LabError> {
    let first = caps
        .meta
        .first()
        .ok_or_else(|| LabError::Invalid("no capture to analyse".into()))?;
    let mut an = Analyzer {
        caps,
        opts,
        fields: Vec::new(),
        issues: Vec::new(),
        constant_segments: 0,
        responses: 0,
    };
    let mut probes = Vec::new();
    for probe in caps.probe_ids() {
        let runs = caps.runs_of(&probe);
        let Some(r0) = runs.first() else { continue };
        let info = caps.probe_info(&probe);
        let recv_steps: Vec<usize> = match info {
            Some(i) => i.recv_steps.clone(),
            None => r0
                .run
                .steps
                .iter()
                .filter(|s| s.kind == "recv")
                .map(|s| s.index)
                .collect(),
        };
        let outcome = outcome_model(&runs);
        if !outcome.consistent {
            let kinds: BTreeSet<String> = runs
                .iter()
                .map(|r| format!("{} by {:?}", r.run.outcome.kind, r.run.outcome.by))
                .collect();
            an.issue(Issue {
                kind: IssueKind::Outcome,
                probe: probe.clone(),
                step: None,
                segment: None,
                field: None,
                reason: format!("connection outcome varies: {kinds:?}"),
                hint: "timeouts or resets that differ between runs; check timeouts or explain it"
                    .into(),
                examples: Vec::new(),
                explained: None,
            });
        }
        let mut earlier: Vec<Vec<(String, Vec<u8>)>> = vec![Vec::new(); runs.len()];
        let mut responses = Vec::new();
        for step in recv_steps {
            let (model, produced) =
                an.analyze_response(&probe, step, r0.run.transport, &runs, &earlier);
            for (e, p) in earlier.iter_mut().zip(produced) {
                e.extend(p);
            }
            responses.push(model);
        }
        an.link_equal_fields(&earlier);
        probes.push(ProbeModel {
            probe: probe.clone(),
            route_class: info.map_or_else(|| probe.clone(), |i| i.route_class.clone()),
            tags: info.map(|i| i.tags.clone()).unwrap_or_default(),
            transport: r0.run.transport,
            service: r0.run.target.service.clone(),
            runs: runs.len(),
            outcome,
            responses,
        });
    }
    // Explanations.
    for issue in &mut an.issues {
        if let Some(e) = opts.explanations.iter().find(|e| e.matches(issue)) {
            issue.explained = Some(e.note.clone());
            if let Some(fid) = &issue.field
                && let Some(f) = an.fields.iter_mut().find(|f| &f.id == fid)
            {
                f.class = FieldClass::Explained {
                    note: e.note.clone(),
                    as_class: e.class.clone(),
                };
            }
        }
    }
    let mut by_class: BTreeMap<String, usize> = BTreeMap::new();
    for f in &an.fields {
        *by_class.entry(f.class.family().to_owned()).or_insert(0) += 1;
    }
    let unclassified = an.issues.iter().filter(|i| i.explained.is_none()).count();
    let explained = an.issues.len() - unclassified;
    let captures = caps
        .meta
        .iter()
        .enumerate()
        .map(|(i, m)| CaptureSummary {
            id: m.id.clone(),
            ref_id: m.target.ref_id.clone(),
            variant: m.target.variant.clone(),
            condition: m.condition.clone(),
            runs: caps.runs.iter().filter(|r| r.capture == i).count(),
        })
        .collect();
    Ok(Analysis {
        schema: ANALYSIS_SCHEMA.to_owned(),
        tool: format!("rsh-lab {}", env!("CARGO_PKG_VERSION")),
        corpus: first.corpus.clone(),
        captures,
        verdict: Verdict {
            ok: unclassified == 0,
            unclassified,
            explained,
            responses: an.responses,
            constant_segments: an.constant_segments,
            fields: an.fields.len(),
            by_class,
        },
        probes,
        fields: an.fields,
        issues: an.issues,
    })
}

#[cfg(test)]
pub(crate) mod tests;
