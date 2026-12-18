//! Values computed from the request count (rsh-profile FORMAT.md §6.2 `request_count(…)`) and
//! the last exchange `max_requests` allows (`connection_policy.last_request`).
//!
//! A decimal number in a literal header line that, across every route candidate whose header
//! line has the same shape (the line with its literal numbers masked), is an exact affine
//! function of the request's position on the connection (`offset + step × (n − 1)`, nonzero
//! integer step, at least [`MIN_POSITIONS`] distinct positions observed) becomes
//! `${request_count(offset=…, step=…)}`: Apache's `Keep-Alive: timeout=5, max=100` countdown,
//! for instance, is one route instead of one route per position. Every observation must fit;
//! one that does not leaves the number literal everywhere.
//!
//! When the derived policy has `max_requests = m`, the answer to the m-th request may differ
//! from the others by header edits (Apache drops `Keep-Alive` and writes `Connection: close`).
//! Those edits become `connection_policy.last_request.edits` when one set of `set`, `remove`
//! and trailing `add` edits turns the previous answer of the same request into the last one,
//! for every probe that reached the limit; the last answer then compiles as the others do and
//! the engine applies the edits.

use std::collections::BTreeMap;
use std::ops::Range;

use rsh_http::{ConnPolicy, HeaderEdit, LastRequestPolicy};
use rsh_profile::TemplateSource;
use rsh_profile::spec::{ConnectionSpec, HeaderSpec, ResponseSpec};

use crate::compiler::FlowReport;
use crate::compiler::emit::Span;
use crate::compiler::plan::{Cand, ProbeIr};
use crate::compiler::provenance::SpanKind;

/// Fewest distinct request positions that establish a counted value.
pub const MIN_POSITIONS: usize = 3;
/// Longest literal number considered (fits an `i64` with room for arithmetic).
const MAX_DIGITS: usize = 15;

/// What [`apply`] changed.
#[derive(Debug, Default)]
pub struct Counted {
    pub reports: Vec<FlowReport>,
    /// `connection_policy.last_request`, when derived.
    pub last_request: Option<serde_json::Value>,
}

/// A piece of a template text: literal or `${…}` expression.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    Lit(Range<usize>),
    Expr(Range<usize>),
}

/// Splits a template text into literal and expression pieces (`$$` stays literal).
fn pieces(s: &str) -> Vec<Piece> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut lit_start = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        match (b.get(i), b.get(i + 1)) {
            (Some(b'$'), Some(b'$')) => i += 2,
            (Some(b'$'), Some(b'{')) => {
                let close = b
                    .get(i..)
                    .and_then(|r| r.iter().position(|&c| c == b'}'))
                    .map(|p| i + p + 1);
                let Some(end) = close else {
                    break;
                };
                if lit_start < i {
                    out.push(Piece::Lit(lit_start..i));
                }
                out.push(Piece::Expr(i..end));
                i = end;
                lit_start = end;
            }
            _ => i += 1,
        }
    }
    if lit_start < b.len() {
        out.push(Piece::Lit(lit_start..b.len()));
    }
    out
}

/// Literal decimal numbers of a template text (byte ranges), and its shape: the text with each
/// of them replaced by `#`.
fn numbers(s: &str) -> (Vec<Range<usize>>, String) {
    let b = s.as_bytes();
    let mut runs = Vec::new();
    let mut shape = String::new();
    for p in pieces(s) {
        match p {
            Piece::Expr(r) => shape.push_str(s.get(r).unwrap_or("")),
            Piece::Lit(r) => {
                let mut i = r.start;
                while i < r.end {
                    if b.get(i).is_some_and(u8::is_ascii_digit) {
                        let start = i;
                        while i < r.end && b.get(i).is_some_and(u8::is_ascii_digit) {
                            i += 1;
                        }
                        runs.push(start..i);
                        shape.push('#');
                    } else {
                        if let Some(c) = s.get(i..i + 1) {
                            shape.push_str(c);
                        }
                        i += 1;
                    }
                }
            }
        }
    }
    (runs, shape)
}

/// The text of a header line (or of its value, for a name/value pair) when it is one text
/// template, with the name it is grouped under.
fn header_text(h: &HeaderSpec) -> Option<(String, &str)> {
    match h {
        HeaderSpec::Raw(TemplateSource::Text(s)) => Some((String::new(), s.as_str())),
        HeaderSpec::Pair {
            name,
            value: TemplateSource::Text(s),
            ..
        } => Some((
            String::from_utf8_lossy(&name.0).to_ascii_lowercase(),
            s.as_str(),
        )),
        _ => None,
    }
}

fn header_text_mut(h: &mut HeaderSpec) -> Option<&mut String> {
    match h {
        HeaderSpec::Raw(TemplateSource::Text(s))
        | HeaderSpec::Pair {
            value: TemplateSource::Text(s),
            ..
        } => Some(s),
        _ => None,
    }
}

/// One literal number: candidate, header, range in the text, request position, value.
struct Point {
    cand: usize,
    header: usize,
    range: Range<usize>,
    n: i64,
    value: i64,
}

/// `(offset, step)` with `value = offset + step × (n − 1)` for every point, step ≠ 0.
fn fit(points: &[&Point]) -> Option<(i64, i64)> {
    let lo = points.iter().min_by_key(|p| p.n)?;
    let hi = points.iter().max_by_key(|p| p.n)?;
    let dn = hi.n.checked_sub(lo.n)?;
    if dn == 0 {
        return None;
    }
    let dv = hi.value.checked_sub(lo.value)?;
    if dv % dn != 0 {
        return None;
    }
    let step = dv / dn;
    if step == 0 {
        return None;
    }
    let offset = lo
        .value
        .checked_sub(step.checked_mul(lo.n.checked_sub(1)?)?)?;
    points
        .iter()
        .all(|p| {
            p.n.checked_sub(1)
                .and_then(|k| step.checked_mul(k))
                .and_then(|x| offset.checked_add(x))
                == Some(p.value)
        })
        .then_some((offset, step))
}

/// Replacements per (candidate, header): byte ranges and the expression that replaces each.
type HeaderEdits = BTreeMap<(usize, usize), Vec<(Range<usize>, String)>>;

/// Turns literal numbers that follow the request count into `request_count(…)` values.
fn count_values(cands: &mut [Cand], out: &mut Vec<FlowReport>) {
    let mut groups: BTreeMap<(String, usize), Vec<Point>> = BTreeMap::new();
    for (ci, c) in cands.iter().enumerate() {
        let Ok(n) = i64::try_from(c.exchange.saturating_add(1)) else {
            continue;
        };
        for (hi, h) in c.emitted.response.headers.iter().enumerate() {
            let Some((name, text)) = header_text(h) else {
                continue;
            };
            let (runs, shape) = numbers(text);
            for (j, r) in runs.into_iter().enumerate() {
                let digits = text.get(r.clone()).unwrap_or("");
                if digits.len() > MAX_DIGITS || (digits.len() > 1 && digits.starts_with('0')) {
                    continue;
                }
                let Ok(value) = digits.parse::<i64>() else {
                    continue;
                };
                groups
                    .entry((format!("{name}\u{0}{shape}"), j))
                    .or_default()
                    .push(Point {
                        cand: ci,
                        header: hi,
                        range: r,
                        n,
                        value,
                    });
            }
        }
    }
    // Replacements per (candidate, header): ranges and the expression, right to left.
    let mut edits: HeaderEdits = BTreeMap::new();
    for ((shape, _), points) in &groups {
        let positions: std::collections::BTreeSet<i64> = points.iter().map(|p| p.n).collect();
        if positions.len() < MIN_POSITIONS {
            continue;
        }
        let refs: Vec<&Point> = points.iter().collect();
        let Some((offset, step)) = fit(&refs) else {
            continue;
        };
        let expr = format!("${{request_count(offset={offset}, step={step})}}");
        for p in points {
            edits
                .entry((p.cand, p.header))
                .or_default()
                .push((p.range.clone(), expr.clone()));
        }
        let shown = shape.split('\u{0}').nth(1).unwrap_or(shape);
        out.push(FlowReport {
            kind: "counted-value".into(),
            detail: format!(
                "`{shown}`: a number equal to {offset} {} {} × (request position − 1) in all {} answers ({} positions, {}–{}): ${{request_count(offset={offset}, step={step})}}",
                if step < 0 { "−" } else { "+" },
                step.unsigned_abs(),
                points.len(),
                positions.len(),
                positions.first().copied().unwrap_or(0),
                positions.last().copied().unwrap_or(0),
            ),
        });
    }
    // Per candidate: the computed numbers in literal-content coordinates (for provenance),
    // from the response as it was, then the text replacements.
    let mut by_cand: BTreeMap<usize, Vec<(usize, Range<usize>, String)>> = BTreeMap::new();
    for ((ci, hi), reps) in edits {
        for (r, expr) in reps {
            by_cand.entry(ci).or_default().push((hi, r, expr));
        }
    }
    for (ci, reps) in by_cand {
        let Some(c) = cands.get_mut(ci) else { continue };
        let mut lit_ranges: Vec<(Range<usize>, String)> = Vec::new();
        for (hi, r, expr) in &reps {
            if let Some(at) = literal_offset(&c.emitted.response, *hi, r.start) {
                lit_ranges.push((at..at.saturating_add(r.len()), expr.clone()));
            }
        }
        let mut reps = reps;
        reps.sort_by_key(|(hi, r, _)| (*hi, std::cmp::Reverse(r.start)));
        for (hi, r, expr) in reps {
            if let Some(text) = c
                .emitted
                .response
                .headers
                .get_mut(hi)
                .and_then(header_text_mut)
                && text.get(r.clone()).is_some()
            {
                text.replace_range(r, &expr);
            }
        }
        c.emitted.wire = split_computed(&c.emitted.wire, &lit_ranges);
    }
}

/// Literal bytes of a template (as provenance counts them: `$$` is one byte, expressions none).
fn literal_len(t: &TemplateSource) -> usize {
    match t {
        TemplateSource::Bytes(b) => b.len(),
        TemplateSource::Parts(v) => v.iter().map(literal_len).sum(),
        TemplateSource::Text(s) => text_literal_len(s),
    }
}

fn text_literal_len(s: &str) -> usize {
    pieces(s)
        .iter()
        .map(|p| match p {
            Piece::Lit(r) => {
                let lit = s.get(r.clone()).unwrap_or("");
                lit.len().saturating_sub(lit.matches("$$").count())
            }
            Piece::Expr(_) => 0,
        })
        .sum()
}

/// Offset, in the route's literal content (provenance order: status, header lines, body), of
/// byte `at` of header `hi`'s text.
fn literal_offset(resp: &ResponseSpec, hi: usize, at: usize) -> Option<usize> {
    if resp.raw.is_some() {
        return None;
    }
    let mut n = resp.status.as_ref().map_or(0, literal_len);
    for (i, h) in resp.headers.iter().enumerate() {
        let (pre, value) = match h {
            HeaderSpec::Raw(t) => (0, t),
            HeaderSpec::Pair {
                name,
                value,
                separator,
            } => (
                name.0.len() + separator.as_ref().map_or(2, |s| s.0.len()),
                value,
            ),
        };
        if i == hi {
            let TemplateSource::Text(s) = value else {
                return None;
            };
            return Some(n + pre + text_literal_len(s.get(..at)?));
        }
        n += pre + literal_len(value);
    }
    None
}

/// `wire` with the literal bytes at `computed` (literal-content coordinates) split out as
/// computed spans.
fn split_computed(wire: &[Span], computed: &[(Range<usize>, String)]) -> Vec<Span> {
    if computed.is_empty() {
        return wire.to_vec();
    }
    let mut out = Vec::new();
    let mut lit = 0usize;
    for s in wire {
        let SpanKind::Literal { at } = &s.kind else {
            out.push(s.clone());
            continue;
        };
        let len = s.rx.len();
        let (a, b) = (lit, lit + len);
        let mut cuts: Vec<&(Range<usize>, String)> = computed
            .iter()
            .filter(|(r, _)| r.start < b && r.end > a)
            .collect();
        cuts.sort_by_key(|(r, _)| r.start);
        let mut pos = a;
        for (r, expr) in cuts {
            let start = r.start.max(a);
            let end = r.end.min(b);
            if start > pos {
                out.push(Span {
                    rx: s.rx.start + (pos - a)..s.rx.start + (start - a),
                    kind: SpanKind::Literal { at: at.clone() },
                });
            }
            if end > start {
                out.push(Span {
                    rx: s.rx.start + (start - a)..s.rx.start + (end - a),
                    kind: SpanKind::Computed {
                        what: expr
                            .trim_start_matches("${")
                            .trim_end_matches('}')
                            .to_owned(),
                    },
                });
            }
            pos = end.max(pos);
        }
        if pos < b {
            out.push(Span {
                rx: s.rx.start + (pos - a)..s.rx.end,
                kind: SpanKind::Literal { at: at.clone() },
            });
        }
        lit = b;
    }
    out
}

/// A header line as `(name, value)` when its text is a literal or template `name: value`.
fn split_line(h: &HeaderSpec) -> Option<(String, String)> {
    match h {
        HeaderSpec::Raw(TemplateSource::Text(s)) => {
            let (n, v) = s.split_once(':')?;
            let v = v.strip_prefix(' ')?;
            Some((n.to_owned(), v.to_owned()))
        }
        HeaderSpec::Pair {
            name,
            value: TemplateSource::Text(v),
            separator,
        } if separator.as_ref().is_none_or(|s| s.0 == b": ") => {
            Some((String::from_utf8_lossy(&name.0).into_owned(), v.clone()))
        }
        _ => None,
    }
}

/// `prev` with `edits` applied as the engine applies them.
fn apply_edits(prev: &[(String, String)], edits: &[HeaderEdit]) -> Vec<(String, String)> {
    let mut v = prev.to_vec();
    for e in edits {
        match e {
            HeaderEdit::Remove { name } => {
                v.retain(|(n, _)| !n.as_bytes().eq_ignore_ascii_case(name.as_slice()));
            }
            HeaderEdit::Set { name, value } => {
                let val = String::from_utf8_lossy(value.as_slice()).into_owned();
                let mut any = false;
                for (n, x) in v.iter_mut() {
                    if n.as_bytes().eq_ignore_ascii_case(name.as_slice()) {
                        *x = val.clone();
                        any = true;
                    }
                }
                if !any {
                    v.push((String::from_utf8_lossy(name.as_slice()).into_owned(), val));
                }
            }
            HeaderEdit::Add { name, value } => v.push((
                String::from_utf8_lossy(name.as_slice()).into_owned(),
                String::from_utf8_lossy(value.as_slice()).into_owned(),
            )),
        }
    }
    v
}

/// The edits that turn `prev` into `last`: removals, literal value changes and trailing
/// additions, checked by applying them.
fn derive_edits(prev: &[(String, String)], last: &[(String, String)]) -> Option<Vec<HeaderEdit>> {
    let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    let mut edits = Vec::new();
    for (n, v) in prev {
        match last.iter().find(|(m, _)| same(m, n)) {
            None => {
                if !edits
                    .iter()
                    .any(|e| matches!(e, HeaderEdit::Remove { name } if name.as_slice().eq_ignore_ascii_case(n.as_bytes())))
                {
                    edits.push(HeaderEdit::Remove {
                        name: n.clone().into(),
                    });
                }
            }
            Some((_, w)) if w != v => {
                if w.contains("${") {
                    return None;
                }
                edits.push(HeaderEdit::Set {
                    name: n.clone().into(),
                    value: w.clone().into(),
                });
            }
            Some(_) => {}
        }
    }
    for (n, w) in last {
        if !prev.iter().any(|(m, _)| same(m, n)) {
            if w.contains("${") {
                return None;
            }
            edits.push(HeaderEdit::Add {
                name: n.clone().into(),
                value: w.clone().into(),
            });
        }
    }
    (apply_edits(prev, &edits) == last).then_some(edits)
}

/// The response without its headers and connection, for comparing two answers.
fn rest_of(r: &ResponseSpec) -> String {
    let mut r = r.clone();
    r.headers.clear();
    r.connection = ConnectionSpec::KeepAlive;
    rsh_profile::spec::to_yaml(&r).unwrap_or_default()
}

/// `last_request` edits from the probes that reached `max_requests`.
fn last_request(
    cands: &mut [Cand],
    probes: &[ProbeIr<'_>],
    policy: &mut ConnPolicy,
    out: &mut Vec<FlowReport>,
) -> Option<serde_json::Value> {
    let m = usize::try_from(policy.max_requests?).ok()?;
    let last_k = m.checked_sub(1)?;
    let prev_k = m.checked_sub(2)?;
    let mut found: Option<Vec<HeaderEdit>> = None;
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    let mut labels = Vec::new();
    for (li, l) in cands.iter().enumerate() {
        if l.exchange != last_k {
            continue;
        }
        let Some(p) = probes.get(l.probe) else {
            continue;
        };
        if p.reachable != m || !matches!(p.fates.get(last_k), Some(ConnectionSpec::Close)) {
            continue;
        }
        let (ri, r) = cands
            .iter()
            .enumerate()
            .find(|(_, c)| c.probe == l.probe && c.exchange == prev_k)?;
        if r.key.id() != l.key.id()
            || rest_of(&r.emitted.response) != rest_of(&l.emitted.response)
            || rsh_profile::spec::to_yaml(&r.vars).ok() != rsh_profile::spec::to_yaml(&l.vars).ok()
        {
            return None;
        }
        let prev: Option<Vec<(String, String)>> =
            r.emitted.response.headers.iter().map(split_line).collect();
        let last: Option<Vec<(String, String)>> =
            l.emitted.response.headers.iter().map(split_line).collect();
        let edits = derive_edits(&prev?, &last?)?;
        if found.as_ref().is_some_and(|f| *f != edits) {
            return None;
        }
        found = Some(edits);
        pairs.push((li, ri));
        labels.push(format!("{}/{}", p.set, p.model.probe));
    }
    let edits = found.filter(|e| !e.is_empty())?;
    // The last answer compiles as the previous one (same probe, same exemplar run: its
    // provenance spans are valid for it); the engine applies the edits.
    for &(li, ri) in &pairs {
        let Some(emitted) = cands.get(ri).map(|r| r.emitted.clone()) else {
            continue;
        };
        if let Some(l) = cands.get_mut(li) {
            l.emitted = emitted;
        }
    }
    let shown: Vec<String> = edits
        .iter()
        .map(|e| match e {
            HeaderEdit::Remove { name } => {
                format!("remove {}", String::from_utf8_lossy(name.as_slice()))
            }
            HeaderEdit::Set { name, value } => format!(
                "set {}: {}",
                String::from_utf8_lossy(name.as_slice()),
                String::from_utf8_lossy(value.as_slice())
            ),
            HeaderEdit::Add { name, value } => format!(
                "add {}: {}",
                String::from_utf8_lossy(name.as_slice()),
                String::from_utf8_lossy(value.as_slice())
            ),
        })
        .collect();
    labels.sort();
    labels.dedup();
    out.push(FlowReport {
        kind: "connection-policy".into(),
        detail: format!(
            "last_request: the answer to request {m} is the previous answer with {} ({}), then the connection closes",
            shown.join(", "),
            labels.join(", ")
        ),
    });
    policy.last_request = LastRequestPolicy { edits, after: None };
    serde_json::to_value(&policy.last_request).ok()
}

/// Counted values, then the last-request edits.
pub fn apply(cands: &mut [Cand], probes: &[ProbeIr<'_>], policy: &mut ConnPolicy) -> Counted {
    let mut c = Counted::default();
    count_values(cands, &mut c.reports);
    c.last_request = last_request(cands, probes, policy, &mut c.reports);
    c
}
