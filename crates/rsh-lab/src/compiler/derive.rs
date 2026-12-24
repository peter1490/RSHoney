//! Request forms nobody captured, derived from how the reference changes its answers between
//! forms it was captured in.
//!
//! A *resource* (a request target) answered in several forms shows what a change of form does:
//! another method, another HTTP version, another `Connection` or `Expect` header, another
//! `Host`. The change is written as a [`Delta`] over the compiled answers and is accepted only
//! when every captured pair within one class of resource (file, directory, page, redirect,
//! error) obeys it, with at least [`DeriveConfig::min_pairs`] different resources behind it. It
//! then answers the resources of that class that were captured in the first form only, and the
//! class rules of missing paths. Two further rules of the same kind: the redirect a directory
//! asked without its final slash gets, and the answer to a conditional request that quotes the
//! validator the resource sent. A route made this way is `derived` in the provenance, with the
//! pairs that show the change. A rule one capture contradicts is refused, never averaged.
//!
//! What is measured: [`DerivationReport::held_out`] holds out every captured (resource, form)
//! answer in turn, derives it from the others and compares.

mod ranges;
mod vars;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;

use indexmap::IndexMap;
use rsh_profile::spec::{
    BeforeBodySpec, BodyFate, BodySpec, BytesMatchSpec, ClassMatchSpec, ConditionSpec,
    ConnectionSpec, FramingSpec, HeaderCondSpec, HeaderSpec, LineEndingSpec, MatchSpec,
    OccurrenceSpec, ResponseSpec, RouteSpec, SpliceSpec, ValuePieceSpec, VariableSpec,
};
use rsh_profile::{ByteLit, FormSpec, HostForm, TemplateSource};
use serde::{Deserialize, Serialize};

use crate::compiler::canonical::{self, Spelled};
use crate::compiler::config::{CompilerConfig, DeriveConfig};
use crate::compiler::emit::{BlobOut, Emitted, Span};
use crate::compiler::forms;
use crate::compiler::general;
use crate::compiler::generate::split_target;
use crate::compiler::plan::{Cand, KeyPlan, ProbeIr};
use crate::compiler::provenance::{self, Derivation, RouteProvenance, RunRef, SpanKind, WireSpan};
use crate::compiler::validators;
use crate::util::{escape_bytes, sha256_hex};

/// Longest path a directory rule writes into a `Location`.
const MAX_DIRECTORY: usize = 256;
/// Wrong leave-one-out predictions named per axis in the report's notes.
const WRONG_NAMED: usize = 8;
/// Most resources a resource class takes into one rule.
const MAX_PAIRS: usize = 512;
/// Request headers that make a request conditional (RFC 9110 §13).
const CONDITIONAL: [&[u8]; 6] = [
    b"if-match",
    b"if-none-match",
    b"if-modified-since",
    b"if-unmodified-since",
    b"if-range",
    b"range",
];
/// A header is one clients commonly send when this many different targets were asked with it:
/// only then can a request that carries it stand for "the request" of its form.
const COMMON_TARGETS: usize = 3;

/// What the derivation did, for the compile report.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DerivationReport {
    /// Routes added.
    pub routes: usize,
    /// Forms of resources and of class rules now answered that no probe captured, by the axes
    /// in which they differ from the form they were derived from.
    pub derived: BTreeMap<String, usize>,
    /// Refused changes: why, and how often a form went unanswered for that reason.
    pub refused: BTreeMap<String, usize>,
    /// Leave-one-out over the compiled corpus: every captured (resource, form) answer held out
    /// in turn and derived from the rest.
    pub held_out: BTreeMap<String, HeldOut>,
    /// What was learned about directories, conditional requests and missing paths.
    pub notes: Vec<String>,
}

/// Outcome of holding out captured answers that differ from their source in one set of axes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOut {
    /// Derived and equal to the capture.
    pub correct: usize,
    /// Derived and different: a rule that would have answered wrongly.
    pub wrong: usize,
    /// No rule: the form stays unanswered.
    pub refused: usize,
}

/// One derived route with everything its provenance needs.
#[derive(Debug)]
pub(crate) struct DerivedRoute {
    pub spec: RouteSpec,
    pub provenance: RouteProvenance,
    /// Blobs the response uses: (candidate they come from, blob).
    pub blobs: Vec<(usize, BlobOut)>,
    /// Exchanges whose `100 Continue` behaviour the route takes over (per-route interim).
    pub interim_from: Vec<(usize, usize)>,
}

/// The result of [`derive`].
#[derive(Debug, Default)]
pub(crate) struct Derived {
    pub routes: Vec<DerivedRoute>,
    pub report: DerivationReport,
    /// The spellings the captures show to be one (`canonical` of the profile).
    pub canonical: rsh_profile::spec::CanonicalSpec,
}

/// A run and the spans of one part of an answer in it.
#[derive(Clone, Debug)]
struct Seg {
    run: RunRef,
    spans: Vec<Span>,
}

#[derive(Clone, Debug)]
struct Line {
    /// Lower-cased header name (empty for the status line).
    name: Vec<u8>,
    /// The template with every variable written out as what it generates.
    canon: String,
    spec: TemplateSource,
    seg: Seg,
}

#[derive(Clone, Debug)]
struct BodyPart {
    canon: String,
    spec: BodySpec,
    /// Length when the body holds no generated value.
    len: Option<usize>,
    seg: Seg,
    blobs: Vec<(usize, BlobOut)>,
}

/// One compiled answer, in parts that can be recombined.
#[derive(Clone, Debug)]
struct Variant {
    status: Line,
    headers: Vec<Line>,
    body: Option<BodyPart>,
    eoh: Seg,
    send_body: bool,
    framing: FramingSpec,
    connection: ConnectionSpec,
    line_ending: LineEndingSpec,
    before_body: Option<BodyFate>,
    vars: IndexMap<String, VariableSpec>,
}

/// The canonical text of a template: every `${var}` replaced by the variable's definition, what
/// it reads through written the same way, so that two routes that generate the same bytes read
/// the same whatever their variables are called.
fn canon(t: &TemplateSource, vars: &IndexMap<String, VariableSpec>, depth: u8) -> String {
    match t {
        TemplateSource::Bytes(b) => escape_bytes(b, usize::MAX),
        TemplateSource::Parts(ps) => ps.iter().map(|p| canon(p, vars, depth)).collect(),
        TemplateSource::Text(s) => {
            let mut out = String::with_capacity(s.len());
            let mut rest = s.as_str();
            while let Some(at) = rest.find('$') {
                out.push_str(rest.get(..at).unwrap_or(""));
                let tail = rest.get(at..).unwrap_or("");
                if let Some(after) = tail.strip_prefix("$$") {
                    out.push_str("$$");
                    rest = after;
                    continue;
                }
                let Some(close) = tail.find('}').filter(|_| tail.starts_with("${")) else {
                    out.push('$');
                    rest = tail.get(1..).unwrap_or("");
                    continue;
                };
                let expr = tail.get(2..close).unwrap_or("");
                let (name, filters) = expr.split_once('|').unwrap_or((expr, ""));
                match vars.get(name.trim()).filter(|_| depth < 4) {
                    Some(v) => {
                        let mut def = serde_yaml_ng::to_string(&vars::bare(v)).unwrap_or_default();
                        for inner in vars::nested(v) {
                            def.push_str(&canon(inner, vars, depth.saturating_add(1)));
                        }
                        out.push_str("${");
                        out.push_str(&def);
                        out.push('|');
                        out.push_str(filters);
                        out.push('}');
                    }
                    None => out.push_str(tail.get(..=close).unwrap_or("")),
                }
                rest = tail.get(close.saturating_add(1)..).unwrap_or("");
            }
            out.push_str(rest);
            out
        }
    }
}

fn header_name(line: &str) -> Vec<u8> {
    line.split(':')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .into_bytes()
}

/// The spans of the header lines, of the end of the head and of the body.
type Segments = (Vec<Vec<Span>>, Vec<Span>, Vec<Span>);

/// Cuts the wire spans of a structured response into status line, header lines, end of head and
/// body.
fn segments(wire: &[Span], headers: usize) -> Option<Segments> {
    let mut lines = Vec::with_capacity(headers.saturating_add(1));
    let mut current = Vec::new();
    let mut at = 0usize;
    while lines.len() <= headers {
        let span = wire.get(at)?;
        at = at.saturating_add(1);
        current.push(span.clone());
        if matches!(&span.kind, SpanKind::Computed { what } if what == "line ending") {
            lines.push(std::mem::take(&mut current));
        }
    }
    let eoh = wire.get(at)?;
    if !matches!(&eoh.kind, SpanKind::Computed { what } if what == "end of head") {
        return None;
    }
    let body = wire.get(at.saturating_add(1)..)?.to_vec();
    Some((lines, vec![eoh.clone()], body))
}

fn body_len(b: &BodySpec, blobs: &[BlobOut]) -> Option<usize> {
    if let Some(sha) = &b.blob {
        return b
            .splices
            .is_empty()
            .then(|| {
                blobs
                    .iter()
                    .find(|x| &x.sha256 == sha)
                    .map(|x| x.bytes.len())
            })
            .flatten();
    }
    if let Some(l) = &b.literal {
        return Some(l.0.len());
    }
    let t = b.text.as_ref()?;
    let (lit, n) = provenance::literal_content(t);
    (n == 0).then_some(lit.len())
}

fn body_canon(b: &BodySpec, vars: &IndexMap<String, VariableSpec>) -> String {
    if let Some(sha) = &b.blob {
        let splices: Vec<String> = b
            .splices
            .iter()
            .map(|s| format!("{}+{}:{}", s.at, s.len, canon(&s.value, vars, 0)))
            .collect();
        return format!("blob {sha} {}", splices.join(","));
    }
    if let Some(l) = &b.literal {
        return format!("literal {}", escape_bytes(&l.0, usize::MAX));
    }
    match &b.text {
        Some(t) => format!("text {}", canon(t, vars, 0)),
        None => "empty".into(),
    }
}

impl Variant {
    /// The parts of an emitted response; `None` when it is not a structured one.
    fn of(
        emitted: &Emitted,
        vars: &IndexMap<String, VariableSpec>,
        before_body: Option<BodyFate>,
        cand: usize,
        run: &RunRef,
    ) -> Option<Variant> {
        let r = &emitted.response;
        if r.raw.is_some() || r.silent || r.handler.is_some() {
            return None;
        }
        let status = r.status.as_ref()?;
        let (lines, eoh, body_spans) = segments(&emitted.wire, r.headers.len())?;
        let mut lines = lines.into_iter();
        let seg = |spans| Seg {
            run: run.clone(),
            spans,
        };
        let status = Line {
            name: Vec::new(),
            canon: canon(status, vars, 0),
            spec: status.clone(),
            seg: seg(lines.next()?),
        };
        let body = r.body.as_ref().map(|b| BodyPart {
            canon: body_canon(b, vars),
            spec: b.clone(),
            len: body_len(b, &emitted.blobs),
            seg: seg(body_spans.clone()),
            blobs: emitted.blobs.iter().map(|x| (cand, x.clone())).collect(),
        });
        if body.is_none() && !body_spans.is_empty() {
            // Framing without a body to send (an empty chunked body): not recombined.
            return None;
        }
        let static_len = body.as_ref().and_then(|b| b.len);
        let mut headers = Vec::with_capacity(r.headers.len());
        for h in &r.headers {
            let HeaderSpec::Raw(t) = h else {
                return None;
            };
            let mut text = canon(t, vars, 0);
            if let Some(n) = static_len {
                text = text.replace("${body.length}", &n.to_string());
            }
            headers.push(Line {
                name: header_name(&text),
                canon: text,
                spec: t.clone(),
                seg: seg(lines.next()?),
            });
        }
        Some(Variant {
            status,
            headers,
            body,
            eoh: seg(eoh),
            send_body: r.send_body,
            framing: r.framing.clone(),
            connection: r.connection.clone(),
            line_ending: r.line_ending,
            before_body,
            vars: vars.clone(),
        })
    }

    fn header(&self, name: &[u8], nth: usize) -> Option<&Line> {
        self.headers.iter().filter(|h| h.name == name).nth(nth)
    }

    /// The condition that request header `request` holds what this answer writes in header
    /// `validator`, when that is literals and persona facts.
    fn quoted(&self, request: &[u8], validator: &[u8]) -> Option<ConditionSpec> {
        let line = self.header(validator, 0)?;
        let TemplateSource::Text(text) = &line.spec else {
            return None;
        };
        let (_, value) = text.split_once(':')?;
        let pieces = validators::pieces(value.trim(), &self.vars)?;
        validators::value_condition(std::str::from_utf8(request).ok()?, &pieces, false)
    }

    /// The condition that header `request` is a list one item of which is what this answer
    /// writes in header `validator`.
    fn quoted_in_list(&self, request: &[u8], validator: &[u8]) -> Option<ConditionSpec> {
        let line = self.header(validator, 0)?;
        let TemplateSource::Text(text) = &line.spec else {
            return None;
        };
        let (_, value) = text.split_once(':')?;
        let pieces = validators::pieces(value.trim(), &self.vars)?;
        validators::value_condition(std::str::from_utf8(request).ok()?, &pieces, true)
    }

    fn body_canon(&self) -> &str {
        self.body.as_ref().map_or("none", |b| b.canon.as_str())
    }

    /// Everything a client sees, as one string: equal strings, equal answers.
    fn meaning(&self) -> String {
        let headers: Vec<&str> = self.headers.iter().map(|h| h.canon.as_str()).collect();
        format!(
            "{}\n{}\n{}\n{}\n{:?}\n{:?}\n{:?}\n{:?}",
            self.status.canon,
            headers.join("\n"),
            self.send_body,
            if self.send_body {
                self.body_canon()
            } else {
                ""
            },
            self.framing,
            self.connection,
            self.line_ending,
            self.before_body,
        )
    }

    /// The answer without what its header values say: the status line, the header names and
    /// the body. A redirect that names the host it was asked for reads alike this way.
    fn shape(&self) -> String {
        let names: Vec<&str> = self
            .headers
            .iter()
            .map(|h| h.canon.split(':').next().unwrap_or_default())
            .collect();
        format!(
            "{}\n{}\n{}\n{}\n{:?}",
            self.status.canon,
            names.join("\n"),
            self.send_body,
            if self.send_body {
                self.body_canon()
            } else {
                ""
            },
            self.connection,
        )
    }

    /// A `Content-Length` that contradicts the body it announces.
    fn length_contradicts(&self) -> bool {
        if !self.send_body {
            return false;
        }
        let Some(len) = self.body.as_ref().and_then(|b| b.len) else {
            return false;
        };
        self.header(b"content-length", 0).is_some_and(|h| {
            h.canon
                .split_once(':')
                .is_some_and(|(_, v)| v.trim().parse::<usize>().is_ok_and(|v| v != len))
        })
    }

    fn response(&self) -> ResponseSpec {
        ResponseSpec {
            status: Some(self.status.spec.clone()),
            headers: self
                .headers
                .iter()
                .map(|h| HeaderSpec::Raw(h.spec.clone()))
                .collect(),
            body: self.body.as_ref().map(|b| b.spec.clone()),
            framing: self.framing.clone(),
            connection: self.connection.clone(),
            line_ending: self.line_ending,
            send_body: self.send_body,
            raw: None,
            handler: None,
            silent: false,
        }
    }

    /// The variables the response names, directly or through another variable.
    fn used_vars(&self) -> IndexMap<String, VariableSpec> {
        let text = serde_yaml_ng::to_string(&self.response()).unwrap_or_default();
        let mut used: IndexMap<String, VariableSpec> = IndexMap::new();
        for (name, v) in &self.vars {
            let referenced = |hay: &str| {
                hay.contains(&format!("${{{name}}}"))
                    || hay.contains(&format!("${{{name} |"))
                    || hay.contains(&format!("${{{name}|"))
            };
            let nested = self.vars.values().any(|o| {
                vars::nested(o)
                    .any(|t| referenced(&serde_yaml_ng::to_string(t).unwrap_or_default()))
            });
            if referenced(&text) || nested {
                used.insert(name.clone(), v.clone());
            }
        }
        used
    }

    /// Wire provenance in response order: literal and computed spans, each with its run.
    fn wire(&self) -> (RunRef, Vec<WireSpan>, BTreeMap<String, String>) {
        let exemplar = self.status.seg.run.clone();
        let mut off = 0usize;
        let mut wire = Vec::new();
        let mut generators = BTreeMap::new();
        let segs = std::iter::once(&self.status.seg)
            .chain(self.headers.iter().map(|h| &h.seg))
            .chain(std::iter::once(&self.eoh))
            .chain(self.body.iter().map(|b| &b.seg));
        for seg in segs {
            for s in &seg.spans {
                if let SpanKind::Field { field, class, expr } = &s.kind {
                    generators.insert(expr.clone(), format!("{field}: {class}"));
                }
                wire.push(WireSpan {
                    off,
                    len: s.rx.len(),
                    rx: [s.rx.start, s.rx.end],
                    kind: s.kind.clone(),
                    from: (seg.run != exemplar).then(|| seg.run.clone()),
                });
                off = off.saturating_add(s.rx.len());
            }
        }
        (exemplar, wire, generators)
    }
}

/// What one part of the derived answer is: the source's, or that of the captured pair that
/// shows the change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Keep,
    Take,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HeaderOp {
    /// The source's `nth` header of this name.
    Copy(Vec<u8>, usize),
    /// Header `k` of the pair's answer: the same in every pair.
    Take(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyOp {
    Keep,
    /// The source's body, not sent.
    Drop,
    Take,
}

/// How an answer changes from one form to another.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Delta {
    /// Header names the sources of the pairs had: a source with another one is not the kind of
    /// answer the change was learned from.
    seen: BTreeSet<Vec<u8>>,
    status: Slot,
    headers: Vec<HeaderOp>,
    body: BodyOp,
    framing: Slot,
    connection: Slot,
    line_ending: Slot,
    before_body: Slot,
}

/// `Keep` when every pair keeps the part, `Take` when every pair answers the same.
fn slot<T: PartialEq>(
    pairs: &[(&Variant, &Variant)],
    get: impl Fn(&Variant) -> T,
    what: &str,
) -> Result<Slot, String> {
    if pairs.iter().all(|(a, b)| get(a) == get(b)) {
        return Ok(Slot::Keep);
    }
    let Some((_, first)) = pairs.first() else {
        return Err("no pair".into());
    };
    let value = get(first);
    if pairs.iter().all(|(_, b)| get(b) == value) {
        return Ok(Slot::Take);
    }
    Err(format!("the pairs disagree on the {what}"))
}

impl Delta {
    /// The one change every pair obeys, or why there is none.
    fn learn(pairs: &[(&Variant, &Variant)]) -> Result<Delta, String> {
        let Some(&(_, first)) = pairs.first() else {
            return Err("no captured pair".into());
        };
        let names =
            |v: &Variant| -> Vec<Vec<u8>> { v.headers.iter().map(|h| h.name.clone()).collect() };
        if pairs
            .iter()
            .any(|(_, b)| names(b) != names(first) || b.send_body != first.send_body)
        {
            return Err(
                "the pairs disagree on the header names or on whether a body follows".into(),
            );
        }
        let mut headers = Vec::with_capacity(first.headers.len());
        let mut seen: HashMap<&[u8], usize> = HashMap::new();
        for (k, h) in first.headers.iter().enumerate() {
            let nth = seen.entry(h.name.as_slice()).or_insert(0);
            let copy = pairs.iter().all(|(a, b)| {
                a.header(&h.name, *nth).map(|l| &l.canon) == b.headers.get(k).map(|l| &l.canon)
            });
            if copy {
                headers.push(HeaderOp::Copy(h.name.clone(), *nth));
            } else if pairs
                .iter()
                .all(|(_, b)| b.headers.get(k).is_some_and(|l| l.canon == h.canon))
            {
                headers.push(HeaderOp::Take(k));
            } else {
                return Err(format!(
                    "the pairs disagree on the {} header",
                    String::from_utf8_lossy(&h.name)
                ));
            }
            *nth = nth.saturating_add(1);
        }
        let body = if !first.send_body {
            BodyOp::Drop
        } else if pairs
            .iter()
            .all(|(a, b)| a.send_body && a.body_canon() == b.body_canon())
        {
            BodyOp::Keep
        } else if pairs
            .iter()
            .all(|(_, b)| b.body_canon() == first.body_canon())
        {
            BodyOp::Take
        } else {
            return Err("the pairs disagree on the body".into());
        };
        Ok(Delta {
            seen: pairs
                .iter()
                .flat_map(|(a, _)| a.headers.iter().map(|h| h.name.clone()))
                .collect(),
            status: slot(pairs, |v| v.status.canon.clone(), "status line")?,
            headers,
            body,
            framing: slot(pairs, |v| v.framing.clone(), "framing")?,
            connection: slot(pairs, |v| v.connection.clone(), "connection outcome")?,
            line_ending: slot(pairs, |v| v.line_ending, "line ending")?,
            before_body: slot(pairs, |v| v.before_body, "moment of the answer")?,
        })
    }

    /// The answer `source` becomes; `b` is the changed answer of the pair the constants are
    /// taken from.
    fn apply(&self, source: &Variant, b: &Variant) -> Result<Variant, String> {
        if let Some(h) = source.headers.iter().find(|h| !self.seen.contains(&h.name)) {
            return Err(format!(
                "no pair's source has a {} header as this one has",
                String::from_utf8_lossy(&h.name)
            ));
        }
        // The variables of both answers name different things. What the source keeps is looked at
        // first: where both generate the same there, the taken parts read the source's value.
        let mut merge = vars::Merge::new(&source.vars, &b.vars);
        if self.status == Slot::Keep {
            merge.kept(&source.status.spec, &b.status.spec);
        }
        for (k, op) in self.headers.iter().enumerate() {
            if let HeaderOp::Copy(name, nth) = op
                && let (Some(kept), Some(there)) = (source.header(name, *nth), b.headers.get(k))
            {
                merge.kept(&kept.spec, &there.spec);
            }
        }
        if self.body != BodyOp::Take
            && let (Some(kept), Some(there)) = (&source.body, &b.body)
        {
            let (kept, there) = (body_templates(&kept.spec), body_templates(&there.spec));
            if kept.len() == there.len() {
                for (a, c) in kept.into_iter().zip(there) {
                    merge.kept(a, c);
                }
            }
        }
        let status = match self.status {
            Slot::Keep => source.status.clone(),
            Slot::Take => taken_line(&mut merge, &b.status, &b.vars)?,
        };
        let mut headers = Vec::with_capacity(self.headers.len());
        for op in &self.headers {
            headers.push(match op {
                HeaderOp::Copy(name, nth) => source
                    .header(name, *nth)
                    .ok_or_else(|| {
                        format!(
                            "the source has no {} header to keep",
                            String::from_utf8_lossy(name)
                        )
                    })?
                    .clone(),
                HeaderOp::Take(k) => {
                    let line = b.headers.get(*k).ok_or("no such header")?;
                    taken_line(&mut merge, line, &b.vars)?
                }
            });
        }
        let (body, send_body) = match self.body {
            BodyOp::Keep => {
                if !source.send_body {
                    return Err("the source sends no body to keep".into());
                }
                (source.body.clone(), true)
            }
            BodyOp::Drop => (source.body.clone(), false),
            BodyOp::Take => {
                let body = match &b.body {
                    Some(part) => Some(taken_body(&mut merge, part, &b.vars)?),
                    None => None,
                };
                (body, b.send_body)
            }
        };
        let pick = |s: Slot| if s == Slot::Keep { source } else { b };
        let out = Variant {
            status,
            headers,
            body,
            eoh: source.eoh.clone(),
            send_body,
            framing: pick(self.framing).framing.clone(),
            connection: pick(self.connection).connection.clone(),
            line_ending: pick(self.line_ending).line_ending,
            before_body: pick(self.before_body).before_body,
            vars: merge.vars,
        };
        if out.length_contradicts() {
            return Err("the announced length would not be that of the body".into());
        }
        Ok(out)
    }
}

/// The templates of a body: its text, or what is inserted into its blob.
fn body_templates(b: &BodySpec) -> Vec<&TemplateSource> {
    b.text
        .iter()
        .chain(b.splices.iter().map(|s| &s.value))
        .collect()
}

/// A header or status line taken from the other answer, its variables renamed for the merged
/// one. `from` are the variables it was captured with.
fn taken_line(
    merge: &mut vars::Merge<'_>,
    line: &Line,
    from: &IndexMap<String, VariableSpec>,
) -> Result<Line, String> {
    let mut out = line.clone();
    out.spec = merge.take(&line.spec);
    merge.spans(&mut out.seg.spans);
    if canon(&out.spec, &merge.vars, 0) != canon(&line.spec, from, 0) {
        return Err("a taken value would not be generated as it was captured".into());
    }
    Ok(out)
}

/// As [`taken_line`], for a body.
fn taken_body(
    merge: &mut vars::Merge<'_>,
    part: &BodyPart,
    from: &IndexMap<String, VariableSpec>,
) -> Result<BodyPart, String> {
    let mut out = part.clone();
    if let Some(text) = &part.spec.text {
        out.spec.text = Some(merge.take(text));
    }
    for splice in &mut out.spec.splices {
        splice.value = merge.take(&splice.value);
    }
    merge.spans(&mut out.seg.spans);
    if body_canon(&out.spec, &merge.vars) != body_canon(&part.spec, from) {
        return Err("a taken value would not be generated as it was captured".into());
    }
    Ok(out)
}

/// A form of request: method and request form.
type Form = (Vec<u8>, FormSpec);

/// A captured answer to one resource in one form.
#[derive(Clone, Debug)]
struct Point {
    variant: Variant,
    probe: usize,
    exchange: usize,
    /// The key the candidate was compiled under.
    matcher: MatchSpec,
    latency: Option<String>,
}

/// How the header of a conditional request relates to the validator of the plain answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Asked {
    /// It quotes what the answer writes in the validator.
    Quotes,
    /// It is `*`.
    Any,
    /// It holds something else (entity tags only: dates are compared by order, not equality).
    Other,
}

/// The conditional headers that are derived, the validator each is compared with, and whether
/// that comparison is one of equality.
const COMPARED: [(&[u8], &[u8], bool); 4] = [
    (b"if-match", b"etag", true),
    (b"if-none-match", b"etag", true),
    (b"if-modified-since", b"last-modified", false),
    (b"if-unmodified-since", b"last-modified", false),
];

/// The validator a conditional header is compared with.
fn compared(header: &[u8]) -> Option<(&'static [u8], bool)> {
    COMPARED
        .iter()
        .find(|(h, _, _)| *h == header)
        .map(|(_, validator, equality)| (*validator, *equality))
}

/// A captured conditional request and its answer.
#[derive(Clone, Debug)]
struct Conditional {
    header: Vec<u8>,
    asked: Asked,
    point: Point,
}

#[derive(Clone, Debug, Default)]
struct Cell {
    /// The plain answer, when every plain request of this form got the same one.
    plain: Option<Point>,
    ambiguous: bool,
    /// Headers of conditional requests captured in this form.
    conditional: Vec<Conditional>,
    /// Requests for a part, captured in this form.
    ranged: Vec<ranges::Ranged>,
}

#[derive(Clone, Debug, Default)]
struct Resource {
    cells: BTreeMap<Form, Cell>,
    /// Exact or any-query routes answer it.
    routed: bool,
}

/// Resources of one surface (`false`: clear, `true`: TLS) by target.
type Surfaces = BTreeMap<bool, BTreeMap<Vec<u8>, Resource>>;

/// The class of resource an answer to `target` shows.
fn class_of(v: &Variant, target: &[u8]) -> Option<String> {
    let code = status_code(v)?;
    let class = match code {
        304 => return None,
        300..=399 => "redirect",
        400..=599 => "error",
        200..=299 => {
            let path = target.split(|&c| c == b'?').next().unwrap_or(target);
            if path.ends_with(b"/") {
                "directory"
            } else if v.header(b"last-modified", 0).is_some() || v.header(b"etag", 0).is_some() {
                "file"
            } else {
                "page"
            }
        }
        _ => return None,
    };
    Some(format!("{class} {code}"))
}

/// The class of a resource: what every plain HTTP/1.1 `GET` (else `HEAD`) with the site's name
/// as `Host` shows, the `skip` form not looked at.
fn resource_class(r: &Resource, target: &[u8], skip: Option<&Form>) -> Option<String> {
    for method in [&b"GET"[..], b"HEAD"] {
        let classes: BTreeSet<Option<String>> = r
            .cells
            .iter()
            .filter(|(form, _)| {
                form.0 == method
                    && form.1.version == "HTTP/1.1"
                    && form.1.host == HostForm::Name
                    && form.1.expect.is_none()
                    && skip != Some(form)
            })
            .filter_map(|(_, c)| c.plain.as_ref())
            .map(|p| class_of(&p.variant, target))
            .collect();
        match classes.len() {
            0 => continue,
            1 => return classes.into_iter().next().flatten(),
            _ => return None,
        }
    }
    None
}

/// The axes in which two forms differ, `+`-joined.
fn axes(a: &Form, b: &Form) -> String {
    let mut out: Vec<String> = Vec::new();
    if a.0 != b.0 {
        out.push(format!("method {}", escape_bytes(&b.0, 16)));
    }
    if a.1.version != b.1.version {
        out.push("version".into());
    }
    if a.1.connection != b.1.connection {
        out.push("connection".into());
    }
    if a.1.host != b.1.host {
        out.push("host".into());
    }
    if a.1.expect != b.1.expect {
        out.push("expect".into());
    }
    if a.1.body != b.1.body {
        out.push("body".into());
    }
    out.join("+")
}

fn distance(a: &Form, b: &Form) -> usize {
    axes(a, b).split('+').filter(|s| !s.is_empty()).count()
}

fn form_words(f: &Form) -> String {
    format!(
        "{} {} connection={} host={:?}{}",
        escape_bytes(&f.0, 16),
        escape_bytes(&f.1.version, 16),
        f.1.connection.as_deref().unwrap_or("absent"),
        f.1.host,
        f.1.expect
            .as_deref()
            .map(|e| format!(" expect={e}"))
            .unwrap_or_default()
    )
}

/// A change shown by captured pairs.
#[derive(Clone, Debug)]
struct Rule {
    delta: Delta,
    /// The changed answer the constants come from.
    provider: Variant,
    provider_member: (usize, usize),
    pairs: Vec<((usize, usize), (usize, usize))>,
}

/// Pairs of answers of resources of `class` in forms `from` and `to`.
fn learn_rule(
    resources: &BTreeMap<Vec<u8>, Resource>,
    classes: &HashMap<Vec<u8>, String>,
    class: &str,
    from: &Form,
    to: &Form,
    excluded: Option<&[u8]>,
    cfg: &DeriveConfig,
) -> Result<Rule, String> {
    let mut pairs: Vec<(&Point, &Point)> = Vec::new();
    let path = |t: &[u8]| t.split(|&c| c == b'?').next().unwrap_or_default().to_vec();
    for (target, r) in resources {
        if excluded.is_some_and(|e| path(e) == path(target))
            || classes.get(target).map(String::as_str) != Some(class)
        {
            continue;
        }
        if let Some(a) = r.cells.get(from).and_then(|c| c.plain.as_ref())
            && let Some(b) = r.cells.get(to).and_then(|c| c.plain.as_ref())
        {
            pairs.push((a, b));
            if pairs.len() >= MAX_PAIRS {
                break;
            }
        }
    }
    if pairs.len() < cfg.min_pairs.max(1) {
        return Err(format!(
            "fewer than {} resources of the class were captured in both forms",
            cfg.min_pairs.max(1)
        ));
    }
    // Two names of one file are one resource.
    if class.starts_with("file") || class.starts_with("directory") || class.starts_with("page") {
        let distinct: BTreeSet<String> = pairs
            .iter()
            .map(|(a, _)| match &a.variant.body {
                Some(b) => b.canon.clone(),
                None => a.variant.meaning(),
            })
            .collect();
        if distinct.len() < cfg.min_pairs.max(1) {
            return Err("the pairs are copies of one resource".into());
        }
    }
    let variants: Vec<(&Variant, &Variant)> = pairs
        .iter()
        .map(|(a, b)| (&a.variant, &b.variant))
        .collect();
    let delta = Delta::learn(&variants)?;
    let Some(&(_, b0)) = pairs.first() else {
        return Err("no captured pair".into());
    };
    for (a, b) in &variants {
        let got = delta.apply(a, &b0.variant)?;
        if got.meaning() != b.meaning() {
            return Err("the change does not give back one of its own pairs".into());
        }
    }
    Ok(Rule {
        delta,
        provider: b0.variant.clone(),
        provider_member: (b0.probe, b0.exchange),
        pairs: pairs
            .iter()
            .map(|(a, b)| ((a.probe, a.exchange), (b.probe, b.exchange)))
            .collect(),
    })
}

/// The rules of one surface, learned once each.
struct Rules<'a> {
    resources: &'a BTreeMap<Vec<u8>, Resource>,
    classes: &'a HashMap<Vec<u8>, String>,
    cfg: &'a DeriveConfig,
    known: BTreeMap<(String, Form, Form), Result<Rule, String>>,
}

impl Rules<'_> {
    fn get(&mut self, class: &str, from: &Form, to: &Form) -> &Result<Rule, String> {
        let (resources, classes, cfg) = (self.resources, self.classes, self.cfg);
        self.known
            .entry((class.to_owned(), from.clone(), to.clone()))
            .or_insert_with(|| learn_rule(resources, classes, class, from, to, None, cfg))
    }
}

/// An answer derived for a form, with what derived it.
#[derive(Clone, Debug)]
struct Prediction {
    variant: Variant,
    from: Form,
    point: Point,
    rule: Rule,
}

/// The answers the rules give a resource in form `to`: all sources must agree.
fn predict(
    rules: &mut dyn FnMut(&Form) -> Result<Rule, String>,
    sources: &[(&Form, &Point)],
    to: &Form,
) -> Result<Prediction, String> {
    let mut found: Vec<Prediction> = Vec::new();
    let mut why: Option<String> = None;
    let mut ordered: Vec<&(&Form, &Point)> = sources.iter().filter(|(f, _)| *f != to).collect();
    ordered.sort_by_key(|(f, _)| (distance(f, to), (*f).clone()));
    for &&(from, point) in &ordered {
        match rules(from) {
            Ok(rule) => match rule.delta.apply(&point.variant, &rule.provider) {
                Ok(variant) => found.push(Prediction {
                    variant,
                    from: from.clone(),
                    point: point.clone(),
                    rule,
                }),
                Err(e) => why = Some(e),
            },
            Err(e) => {
                why.get_or_insert(e);
            }
        }
    }
    let Some(first) = found.first() else {
        return Err(why.unwrap_or_else(|| "no captured form to start from".into()));
    };
    let meaning = first.variant.meaning();
    if found.iter().any(|p| p.variant.meaning() != meaning) {
        return Err("changes from two captured forms give different answers".into());
    }
    found
        .into_iter()
        .next()
        .ok_or_else(|| "no captured form to start from".into())
}

/// Header names of requests, lower case.
fn header_names(view: &rsh_profile::HttpRequestView) -> Vec<Vec<u8>> {
    view.headers
        .iter()
        .map(|(n, _)| n.to_ascii_lowercase())
        .collect()
}

/// What [`derive`] works from.
pub(crate) struct Input<'a> {
    pub probes: &'a [ProbeIr<'a>],
    pub cands: &'a [Cand],
    /// Candidates of probes that compiled.
    pub live: &'a [usize],
    pub routes: &'a [RouteSpec],
    /// Latency class of the route that answers each (probe, exchange).
    pub latency: &'a HashMap<(usize, usize), Option<String>>,
    /// The accepted class rules: (route id, exemplar candidate, its emitted response).
    pub classes: &'a [(String, usize, Emitted)],
    pub cfg: &'a CompilerConfig,
}

/// A conditional request that was captured: its surface, target, form, the headers it sent and
/// its answer.
type Sent = (bool, Vec<u8>, Form, Vec<(Vec<u8>, Vec<u8>)>, Point);

/// The resources of the live candidates, by surface, and every plain captured answer by the
/// target it was asked with.
fn collect(input: &Input<'_>) -> (Surfaces, Vec<Spelled>, Vec<Unknown>) {
    // Which headers clients commonly send, and which requests are plain.
    let mut targets_of: HashMap<Vec<u8>, HashSet<Vec<u8>>> = HashMap::new();
    for &ci in input.live {
        let Some(c) = input.cands.get(ci) else {
            continue;
        };
        let Some(e) = exchange(input, c) else {
            continue;
        };
        for n in header_names(&e.view) {
            targets_of
                .entry(n)
                .or_default()
                .insert(e.view.target.to_vec());
        }
    }
    let common = |n: &[u8]| targets_of.get(n).is_some_and(|t| t.len() >= COMMON_TARGETS);

    let mut spellings: Vec<Spelled> = Vec::new();
    let mut unknown: Vec<Unknown> = Vec::new();
    let mut surfaces: Surfaces = BTreeMap::new();
    // Every captured request occupies its form, compiled or not: a form that was captured is
    // never answered by derivation.
    for p in input.probes {
        let surface = p.runs.first().is_some_and(|r| !r.run.tls.is_empty());
        for (k, key) in p.keys.iter().enumerate() {
            let (method, target) = match key {
                KeyPlan::Exact { method, target } => (method.clone(), target.clone()),
                KeyPlan::AnyQuery { method, path } => (method.clone(), path.clone().into_bytes()),
                _ => continue,
            };
            let Some(form) = p
                .exchanges
                .first()
                .and_then(|e| e.get(k))
                .and_then(|e| forms::form_of(e, &input.cfg.forms))
            else {
                continue;
            };
            surfaces
                .entry(surface)
                .or_default()
                .entry(target)
                .or_default()
                .cells
                .entry((method, form))
                .or_default();
        }
    }
    let mut conditional: Vec<Sent> = Vec::new();
    for &ci in input.live {
        let Some(c) = input.cands.get(ci) else {
            continue;
        };
        let keyed = match &c.key {
            KeyPlan::Exact { method, target } => Some((method.clone(), target.clone())),
            KeyPlan::AnyQuery { method, path } => Some((method.clone(), path.clone().into_bytes())),
            _ => None,
        };
        let Some(p) = input.probes.get(c.probe) else {
            continue;
        };
        let Some(e) = exchange(input, c) else {
            continue;
        };
        let Some(form) = forms::form_of(e, &input.cfg.forms) else {
            continue;
        };
        let Some(run) = p.runs.first() else {
            continue;
        };
        if !c.sets.is_empty() {
            continue;
        }
        let run_ref = RunRef {
            source: p.src,
            capture: p.meta.id.clone(),
            run: run.run.run.clone(),
        };
        let surface = !run.run.tls.is_empty();
        let variant = Variant::of(&c.emitted, &c.vars, c.before_body, ci, &run_ref);
        let matcher = c.key.matcher().0;
        let special: Vec<(Vec<u8>, Vec<u8>)> = e
            .view
            .headers
            .iter()
            .filter(|(n, _)| {
                let n = n.to_ascii_lowercase();
                CONDITIONAL.contains(&n.as_slice()) || !common(&n)
            })
            .map(|(n, v)| (n.to_ascii_lowercase(), v.to_vec()))
            .collect();
        // A request whose `Host` may be refused for itself is not evidence about its target.
        let plain = special.is_empty()
            && e.view.anomalies.iter().all(|a| a == "missing-host")
            && e.view
                .headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case(b"host"))
                .all(|(_, v)| plain_host(v));
        if plain
            && c.exchange == 0
            && let Some(v) = &variant
        {
            let named = FormSpec {
                host: HostForm::Name,
                ..form.clone()
            };
            spellings.push(Spelled {
                address: match form.host {
                    HostForm::Name => Some(false),
                    HostForm::Address => Some(true),
                    _ => None,
                },
                named_form: format!("{:?} {named:?}", e.view.method),
                surface,
                target: e.view.target.to_vec(),
                form: format!("{:?} {form:?}", e.view.method),
                meaning: v.meaning(),
                shape: v.shape(),
                informative: class_of(v, &e.view.target).is_some_and(|c| !c.starts_with("error")),
            });
        }
        let Some((method, target)) = keyed else {
            // A path the probe draws anew in every run names nothing the site has.
            if plain
                && c.exchange == 0
                && let Some(variant) = variant
                && let KeyPlan::Param {
                    method,
                    path,
                    query: None,
                    blind_query: false,
                    ..
                } = &c.key
                && drawn_segment(path)
            {
                unknown.push(Unknown {
                    surface,
                    form: (method.clone(), form),
                    point: Point {
                        variant,
                        probe: c.probe,
                        exchange: c.exchange,
                        matcher: c.key.matcher().0,
                        latency: input.latency.get(&(c.probe, c.exchange)).cloned().flatten(),
                    },
                });
            }
            continue;
        };
        let key: Form = (method, form);
        let cell = surfaces
            .entry(surface)
            .or_default()
            .entry(target.clone())
            .or_default()
            .cells
            .entry(key.clone())
            .or_default();
        let Some(variant) = variant else {
            // An answer that has no parts still occupies the form.
            cell.ambiguous = true;
            cell.plain = None;
            continue;
        };
        let point = Point {
            variant,
            probe: c.probe,
            exchange: c.exchange,
            matcher,
            latency: input.latency.get(&(c.probe, c.exchange)).cloned().flatten(),
        };
        if plain {
            if c.exchange != 0 {
                continue;
            }
            match &cell.plain {
                _ if cell.ambiguous => {}
                None => cell.plain = Some(point),
                Some(old) if old.variant.meaning() == point.variant.meaning() => {}
                Some(_) => {
                    cell.ambiguous = true;
                    cell.plain = None;
                }
            }
        } else if !special.is_empty() {
            conditional.push((surface, target, key, special, point));
        }
    }
    // Conditional requests, by what they hold of the plain answer's validator.
    for (surface, target, form, special, point) in conditional {
        let [(header, value)] = special.as_slice() else {
            continue;
        };
        if header == b"range" {
            if let Some(cell) = surfaces
                .get_mut(&surface)
                .and_then(|s| s.get_mut(&target))
                .and_then(|r| r.cells.get_mut(&form))
            {
                cell.ranged.push(ranges::Ranged {
                    value: value.clone(),
                    point,
                });
            }
            continue;
        }
        let Some((validator, equality)) = compared(header) else {
            continue;
        };
        let Some(cell) = surfaces
            .get_mut(&surface)
            .and_then(|s| s.get_mut(&target))
            .and_then(|r| r.cells.get_mut(&form))
        else {
            continue;
        };
        let Some(sent) = cell.plain.as_ref().and_then(|plain| {
            input
                .probes
                .get(plain.probe)
                .and_then(|p| validators::captured_header(p, plain.exchange, validator))
                .filter(|v| !v.is_empty())
        }) else {
            continue;
        };
        let asked = if value.as_slice() == sent {
            Asked::Quotes
        } else if !equality {
            continue;
        } else if value.as_slice() == b"*" {
            Asked::Any
        } else if crate::util::find(value, sent).is_some() {
            // A list or a weak tag that holds the validator: neither it nor another value.
            continue;
        } else {
            Asked::Other
        };
        cell.conditional.push(Conditional {
            header: header.clone(),
            asked,
            point,
        });
    }
    (surfaces, spellings, unknown)
}

/// Whether a `Host` value leaves no port announced and not given (`name:`). Its form reads as a
/// name's (rsh-profile's host forms allow an empty port), yet a server may refuse it, which says
/// nothing about the target.
fn plain_host(value: &[u8]) -> bool {
    !value.trim_ascii().ends_with(b":")
}

/// A captured answer to a path the site cannot have.
struct Unknown {
    surface: bool,
    form: Form,
    point: Point,
}

/// Whether `path` is one segment, all of it drawn.
fn drawn_segment(path: &str) -> bool {
    path.strip_prefix("/{")
        .and_then(|p| p.strip_suffix('}'))
        .is_some_and(|name| !name.is_empty() && !name.contains(['/', '{']))
}

fn exchange<'a>(
    input: &'a Input<'_>,
    c: &Cand,
) -> Option<&'a crate::compiler::request::ExchangeView> {
    input
        .probes
        .get(c.probe)?
        .exchanges
        .first()?
        .get(c.exchange)
}

/// The exact or any-query key of a matcher: (method, target).
fn key_of(m: &MatchSpec) -> Option<(Vec<u8>, Vec<u8>)> {
    match m {
        MatchSpec::Exact(e) => Some((e.method.0.clone(), e.target.0.clone())),
        MatchSpec::Parametric(p) => {
            let method = p.method.as_ref()?.equals.as_ref()?.0.clone();
            (!p.path.contains([':', '*', '{'])).then(|| (method, p.path.clone().into_bytes()))
        }
        _ => None,
    }
}

/// The surface a route is restricted to.
fn surface_condition(when: Option<&ConditionSpec>) -> Option<bool> {
    match when? {
        ConditionSpec::Tls(t) => Some(*t),
        ConditionSpec::All(v) => v.iter().find_map(|c| surface_condition(Some(c))),
        _ => None,
    }
}

/// The forms, surface and priority of one route.
type Answering = (Vec<FormSpec>, Option<bool>, i32);

/// Which keys the existing routes answer, in which forms and on which surface.
#[derive(Default)]
struct Answered {
    routes: HashMap<(Vec<u8>, Vec<u8>), Vec<Answering>>,
    targets: HashSet<Vec<u8>>,
}

impl Answered {
    fn of(routes: &[RouteSpec]) -> Answered {
        let mut a = Answered::default();
        for r in routes {
            if let Some(key) = key_of(&r.matcher) {
                a.targets.insert(key.1.clone());
                a.routes.entry(key).or_default().push((
                    r.forms.clone(),
                    surface_condition(r.when.as_ref()),
                    r.priority,
                ));
            }
        }
        a
    }

    fn covers(&self, form: &Form, target: &[u8], surface: bool) -> bool {
        self.routes
            .get(&(form.0.clone(), target.to_vec()))
            .is_some_and(|r| {
                r.iter().any(|(forms, tls, _)| {
                    (forms.is_empty() || forms.contains(&form.1))
                        && tls.is_none_or(|t| t == surface)
                })
            })
    }

    fn top_priority(&self, method: &[u8], target: &[u8]) -> i32 {
        self.routes
            .get(&(method.to_vec(), target.to_vec()))
            .and_then(|r| r.iter().map(|x| x.2).max())
            .unwrap_or(0)
    }
}

/// A derived answer waiting to be made into a route.
struct Pending {
    matcher: MatchSpec,
    when: Vec<ConditionSpec>,
    priority: i32,
    form: FormSpec,
    surface: bool,
    variant: Variant,
    latency: Option<String>,
    source: (usize, usize),
    rule: String,
    pairs: Vec<((usize, usize), (usize, usize))>,
    interim_from: Vec<(usize, usize)>,
    class_rule: bool,
}

fn member_name(input: &Input<'_>, m: (usize, usize)) -> String {
    input
        .probes
        .get(m.0)
        .map_or_else(String::new, |p| p.member(m.1))
}

/// Makes routes of the pending answers: one per matcher, condition and answer, holding every
/// form and, where both surfaces give it, no surface condition.
fn assemble(input: &Input<'_>, pending: Vec<Pending>, two_surfaces: bool) -> Vec<DerivedRoute> {
    type Same = String;
    let same = |p: &Pending| -> Same {
        format!(
            "{:?}\n{:?}\n{}\n{}",
            p.matcher,
            p.when,
            p.priority,
            p.variant.meaning()
        )
    };
    // Surfaces that give each (answer, form).
    let mut surfaces: BTreeMap<(Same, FormSpec), BTreeSet<bool>> = BTreeMap::new();
    for p in &pending {
        surfaces
            .entry((same(p), p.form.clone()))
            .or_default()
            .insert(p.surface);
    }
    let mut groups: Vec<(Same, Option<bool>, Vec<FormSpec>, Pending)> = Vec::new();
    let mut at: HashMap<(Same, Option<bool>), usize> = HashMap::new();
    for p in pending {
        let key = same(&p);
        let on = surfaces.get(&(key.clone(), p.form.clone()));
        let tls = (two_surfaces && on.is_none_or(|s| s.len() < 2)).then_some(p.surface);
        match at.get(&(key.clone(), tls)) {
            Some(&i) => {
                if let Some(g) = groups.get_mut(i)
                    && !g.2.contains(&p.form)
                {
                    g.2.push(p.form);
                }
            }
            None => {
                at.insert((key.clone(), tls), groups.len());
                groups.push((key, tls, vec![p.form.clone()], p));
            }
        }
    }
    // A class rule with more conditions goes first: the runtime takes the first that holds.
    let conditions = |p: &Pending| if p.class_rule { p.when.len() } else { 0 };
    groups.sort_by_key(|g| (g.3.class_rule, std::cmp::Reverse(conditions(&g.3))));
    let mut out = Vec::with_capacity(groups.len());
    let mut ids: HashSet<String> = input.routes.iter().map(|r| r.id.clone()).collect();
    for (_, tls, mut forms, p) in groups {
        forms.sort();
        let base = if p.class_rule {
            "class.derived"
        } else {
            "derived"
        };
        let digest = sha256_hex(
            format!(
                "{:?}{:?}{}{}",
                p.matcher,
                tls,
                p.variant.meaning(),
                p.priority
            )
            .as_bytes(),
        );
        let stem = format!("{base}.{}", digest.get(..12).unwrap_or(""));
        let mut id = stem.clone();
        let mut n = 1u32;
        while !ids.insert(id.clone()) {
            n = n.saturating_add(1);
            id = format!("{stem}-{n}");
        }
        let mut when = p.when.clone();
        if let Some(t) = tls {
            when.push(ConditionSpec::Tls(t));
        }
        let vars = p.variant.used_vars();
        let spec = RouteSpec {
            id: id.clone(),
            layer: None,
            matcher: p.matcher.clone(),
            when: match when.len() {
                0 => None,
                _ => Some(ConditionSpec::All(when)),
            },
            priority: p.priority,
            response: p.variant.response(),
            latency: p.latency.clone(),
            vars,
            events: Vec::new(),
            signature: None,
            stage: None,
            handoff: false,
            evidence: Some(format!("derived: {}", p.rule)),
            before_body: p.variant.before_body.map(|body| BeforeBodySpec { body }),
            forms,
        };
        let (exemplar, wire, generators) = p.variant.wire();
        let mut blobs = Vec::new();
        if let Some(b) = &p.variant.body {
            blobs = b.blobs.clone();
        }
        let provenance = RouteProvenance {
            route: id,
            tier: "derived".into(),
            members: vec![member_name(input, p.source)],
            exemplar,
            wire,
            generators,
            derived: Some(Derivation {
                rule: p.rule,
                pairs: p
                    .pairs
                    .iter()
                    .map(|&(a, b)| [member_name(input, a), member_name(input, b)])
                    .collect(),
            }),
        };
        out.push(DerivedRoute {
            spec,
            provenance,
            blobs,
            interim_from: p.interim_from,
        });
    }
    out
}

fn bump(map: &mut BTreeMap<String, usize>, key: &str) {
    let n = map.entry(key.to_owned()).or_default();
    *n = n.saturating_add(1);
}

/// The directories captured resources show: asked with their slash and answered, or holding a
/// file, and contradicted by no captured answer on either surface.
fn directories(
    resources: &BTreeMap<Vec<u8>, Resource>,
    classes: &HashMap<Vec<u8>, String>,
    surfaces: &Surfaces,
) -> BTreeSet<Vec<u8>> {
    let mut out = BTreeSet::new();
    for target in resources.keys() {
        let Some(class) = classes.get(target) else {
            continue;
        };
        if target.contains(&b'?') {
            continue;
        }
        // The root has no spelling without its slash.
        if class.starts_with("directory") && target.len() > 1 {
            out.insert(target.clone());
        }
        if class.starts_with("file") {
            for (i, _) in target.iter().enumerate().filter(|(_, c)| **c == b'/') {
                if let Some(d) = target.get(..=i).filter(|d| d.len() > 1) {
                    out.insert(d.to_vec());
                }
            }
        }
    }
    out.retain(|d| !denied(surfaces, d));
    out
}

/// Whether a captured `GET` or `HEAD` shows that there is no directory at `d` (which ends with
/// `/`): the reference says it has nothing there, or nothing at the spelling without the slash
/// while the spelling with it was never answered with success. A file below a path does not
/// make the path a directory of the site: an alias or a script mapping serves it all the same.
fn denied(surfaces: &Surfaces, d: &[u8]) -> bool {
    let codes = |target: &[u8]| -> BTreeSet<u16> {
        surfaces
            .values()
            .filter_map(|r| r.get(target))
            .flat_map(|r| &r.cells)
            .filter(|((method, _), _)| method == b"GET" || method == b"HEAD")
            .filter_map(|(_, c)| c.plain.as_ref())
            .filter_map(|p| status_code(&p.variant))
            .collect()
    };
    let with = codes(d);
    if with.contains(&404) || with.contains(&410) {
        return true;
    }
    let Some(without) = d.strip_suffix(b"/") else {
        return false;
    };
    !with.iter().any(|c| (200..300).contains(c))
        && codes(without).iter().any(|c| matches!(c, 403 | 404 | 410))
}

/// The status code an answer shows.
fn status_code(v: &Variant) -> Option<u16> {
    v.status.canon.split(' ').nth(1)?.parse().ok()
}

/// A path a directory rule may write into a header as it stands.
fn plain_path(p: &[u8]) -> bool {
    p.len() <= MAX_DIRECTORY
        && p.starts_with(b"/")
        && !p.ends_with(b"/")
        // Another spelling of a path is not a directory of its own.
        && p.split(|&c| c == b'/')
            .skip(1)
            .all(|seg| !matches!(seg, b"" | b"." | b".."))
        && p.iter()
            .all(|&c| c.is_ascii_alphanumeric() || b"/._~-".contains(&c))
}

/// A directory redirect shown by captures: the header that names the directory, and where.
#[derive(Clone, Debug)]
struct DirRule {
    /// The redirect of the pair the parts come from, and its directory.
    provider: Variant,
    path: Vec<u8>,
    member: (usize, usize),
    /// Header that names the directory.
    header: usize,
    latency: Option<String>,
    pairs: Vec<(usize, usize)>,
}

/// Marks the captured bytes of every `needle` (a path and its slash) in the literal spans as
/// the value `var`. `rx` holds the bytes the spans describe. Returns the spans and how often it
/// was marked.
fn mark_path(spans: &[Span], rx: &[u8], needle: &str, var: &str) -> Option<(Vec<Span>, usize)> {
    let path_len = needle.len().checked_sub(1)?;
    let mut out = Vec::with_capacity(spans.len());
    let mut found = 0usize;
    for s in spans {
        if !matches!(s.kind, SpanKind::Literal { .. }) {
            out.push(s.clone());
            continue;
        }
        let bytes = rx.get(s.rx.clone())?;
        let mut from = 0usize;
        let mut done = 0usize;
        while let Some(at) = bytes
            .get(from..)
            .and_then(|b| crate::util::find(b, needle.as_bytes()))
        {
            let start = s.rx.start.checked_add(from)?.checked_add(at)?;
            let end = start.checked_add(path_len)?;
            out.push(Span {
                rx: s.rx.start.checked_add(done)?..start,
                kind: s.kind.clone(),
            });
            out.push(Span {
                rx: start..end,
                kind: SpanKind::Field {
                    field: "directory".into(),
                    class: "the directory asked for".into(),
                    expr: var.to_owned(),
                },
            });
            found = found.checked_add(1)?;
            done = end.checked_sub(s.rx.start)?;
            from = from.checked_add(at)?.checked_add(needle.len())?;
        }
        out.push(Span {
            rx: s.rx.start.checked_add(done)?..s.rx.end,
            kind: s.kind.clone(),
        });
    }
    out.retain(|s| !s.rx.is_empty());
    Some((out, found))
}

/// Replaces every `needle` of a template by `${var}/` and marks its captured bytes
/// ([`mark_path`]). The template and the spans must show it equally often, so that no byte of
/// a field or a header name is taken for it.
fn rewrite_path(
    text: &str,
    spans: &[Span],
    rx: &[u8],
    needle: &str,
    var: &str,
) -> Option<(String, Vec<Span>, usize)> {
    let (spans, found) = mark_path(spans, rx, needle, var)?;
    if text.matches(needle).count() != found {
        return None;
    }
    Some((text.replace(needle, &format!("${{{var}}}/")), spans, found))
}

/// A blob without the path bytes of every `needle` (a path and its slash), which insertions of
/// `${var}` write instead: a compiled blob holds captured bytes only and its splices insert.
/// Returns the blob, its splices and how many paths were cut. A path that another insertion
/// splits is left as it is.
fn cut_path(
    blob: &BlobOut,
    splices: &[SpliceSpec],
    needle: &str,
    var: &str,
) -> Option<(BlobOut, Vec<SpliceSpec>, usize)> {
    let path_len = needle.len().checked_sub(1)?;
    let mut cuts: Vec<Range<usize>> = Vec::new();
    let mut from = 0usize;
    while let Some(found) = blob
        .bytes
        .get(from..)
        .and_then(|b| crate::util::find(b, needle.as_bytes()))
    {
        let at = from.checked_add(found)?;
        let end = at.checked_add(path_len)?;
        if !splices.iter().any(|s| at < s.at && s.at <= end) {
            cuts.push(at..end);
        }
        from = at.checked_add(needle.len())?;
    }
    // Where an offset of the old blob is in the new one.
    let moved = |old: usize| -> usize {
        let removed: usize = cuts
            .iter()
            .map(|c| c.end.min(old).saturating_sub(c.start))
            .sum();
        old.saturating_sub(removed)
    };
    let mut bytes = Vec::with_capacity(blob.bytes.len());
    let mut at = 0usize;
    for c in &cuts {
        bytes.extend_from_slice(blob.bytes.get(at..c.start)?);
        at = c.end;
    }
    bytes.extend_from_slice(blob.bytes.get(at..)?);
    let mut spans = Vec::new();
    for (off, rx) in &blob.spans {
        let end = off.checked_add(rx.len())?;
        let mut piece = *off;
        for c in cuts.iter().filter(|c| c.start < end && *off < c.end) {
            if c.start > piece {
                let start = rx.start.checked_add(piece.checked_sub(*off)?)?;
                let len = c.start.checked_sub(piece)?;
                spans.push((moved(piece), start..start.checked_add(len)?));
            }
            piece = c.end.max(piece);
        }
        if end > piece {
            let start = rx.start.checked_add(piece.checked_sub(*off)?)?;
            spans.push((moved(piece), start..rx.end));
        }
    }
    // A stable sort: an insertion already before a path stays before it.
    let mut out: Vec<SpliceSpec> = splices
        .iter()
        .map(|s| SpliceSpec {
            at: moved(s.at),
            ..s.clone()
        })
        .collect();
    out.extend(cuts.iter().map(|c| SpliceSpec {
        at: moved(c.start),
        len: 0,
        value: TemplateSource::Text(format!("${{{var}}}")),
    }));
    out.sort_by_key(|s| s.at);
    Some((
        BlobOut {
            sha256: sha256_hex(&bytes),
            bytes,
            spans,
        },
        out,
        cuts.len(),
    ))
}

/// The body as written, its generated places as the text of what generates them: two bodies
/// that differ only in one path read equal once that path is named alike.
fn body_written(v: &Variant) -> Option<Vec<u8>> {
    let Some(body) = &v.body else {
        return Some(Vec::new());
    };
    if let Some(sha) = &body.spec.blob {
        let blob = &body.blobs.iter().find(|(_, b)| &b.sha256 == sha)?.1.bytes;
        let mut out = Vec::with_capacity(blob.len());
        let mut at = 0usize;
        for s in &body.spec.splices {
            out.extend_from_slice(blob.get(at..s.at)?);
            out.extend_from_slice(canon(&s.value, &v.vars, 0).as_bytes());
            at = s.at.checked_add(s.len)?;
        }
        out.extend_from_slice(blob.get(at..)?);
        return Some(out);
    }
    Some(body.canon.clone().into_bytes())
}

/// `hay` with every `from` replaced by `to`.
fn replace_bytes(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut rest = hay;
    while let Some(at) = crate::util::find(rest, from) {
        out.extend_from_slice(rest.get(..at).unwrap_or_default());
        out.extend_from_slice(to);
        rest = rest
            .get(at.saturating_add(from.len().max(1))..)
            .unwrap_or_default();
    }
    out.extend_from_slice(rest);
    out
}

/// The redirect with the directory `path` replaced by a value of its own: in its `Location`
/// and wherever its body writes it too. `rx` holds the bytes of the answer the parts come from.
fn redirect_to(rule: &DirRule, rx: &[u8], path: &[u8], var: &str) -> Option<Variant> {
    let mut v = rule.provider.clone();
    let needle = format!("{}/", std::str::from_utf8(&rule.path).ok()?);
    v.vars.insert(
        var.to_owned(),
        VariableSpec {
            literal: Some(ByteLit(path.to_vec())),
            ..VariableSpec::default()
        },
    );
    let line = v.headers.get_mut(rule.header)?;
    let TemplateSource::Text(text) = &line.spec else {
        return None;
    };
    let (text, spans, found) = rewrite_path(text, &line.seg.spans, rx, &needle, var)?;
    if found == 0 {
        return None;
    }
    line.spec = TemplateSource::Text(text);
    line.seg.spans = spans;
    line.canon = canon(&line.spec, &v.vars, 0);
    if let Some(body) = v.body.as_mut() {
        if let Some(sha) = body.spec.blob.clone() {
            let entry = body.blobs.iter_mut().find(|(_, b)| b.sha256 == sha)?;
            let (blob, splices, cut) = cut_path(&entry.1, &body.spec.splices, &needle, var)?;
            let (mut spans, found) = mark_path(&body.seg.spans, rx, &needle, var)?;
            if found != cut {
                return None;
            }
            if cut > 0 {
                // The literal spans name the blob that holds their bytes.
                let (old, new) = (format!("blob {sha}"), format!("blob {}", blob.sha256));
                for s in &mut spans {
                    if let SpanKind::Literal { at } = &mut s.kind {
                        *at = at.replace(&old, &new);
                    }
                }
                body.spec.blob = Some(blob.sha256.clone());
                body.spec.splices = splices;
                entry.1 = blob;
                body.seg.spans = spans;
                body.len = None;
                body.canon = body_canon(&body.spec, &v.vars);
            }
        } else if let Some(TemplateSource::Text(text)) = &body.spec.text {
            let (text, spans, found) = rewrite_path(text, &body.seg.spans, rx, &needle, var)?;
            if found > 0 {
                body.spec.text = Some(TemplateSource::Text(text));
                body.seg.spans = spans;
                body.len = None;
                body.canon = body_canon(&body.spec, &v.vars);
            }
        } else if body.canon.contains(&needle) {
            // A body that names the directory and cannot be rewritten.
            return None;
        }
    }
    Some(v)
}

/// A redirect of directory `q` with its own path taken out: what `header`, the `Location`,
/// writes around it, and everything else.
fn redirect_shape(
    v: &Variant,
    q: &[u8],
    header: usize,
) -> Option<(String, String, String, Vec<u8>)> {
    let needle = format!("{}/", std::str::from_utf8(q).ok()?);
    let line = v.headers.get(header)?;
    let at = line.canon.rfind(&needle)?;
    let before = line.canon.get(..at)?.to_owned();
    let after = line.canon.get(at.checked_add(q.len())?..)?.to_owned();
    let mut rest = v.clone();
    rest.headers.remove(header);
    let body = if rest.send_body {
        body_written(&rest)?
    } else {
        Vec::new()
    };
    rest.body = None;
    Some((
        before,
        after,
        rest.meaning(),
        replace_bytes(&body, needle.as_bytes(), b"\x01/"),
    ))
}

/// The directory redirect in form `form`, shown by at least the minimum of captured
/// directories and contradicted by none.
fn dir_rule(
    resources: &BTreeMap<Vec<u8>, Resource>,
    dirs: &BTreeSet<Vec<u8>>,
    form: &Form,
    excluded: Option<&[u8]>,
    cfg: &DeriveConfig,
) -> Result<DirRule, String> {
    let mut shown: Vec<(Vec<u8>, &Point)> = Vec::new();
    for d in dirs {
        let Some(q) = d.strip_suffix(b"/") else {
            continue;
        };
        if excluded == Some(q) || !plain_path(q) {
            continue;
        }
        let Some(p) = resources
            .get(q)
            .and_then(|r| r.cells.get(form))
            .and_then(|c| c.plain.as_ref())
        else {
            continue;
        };
        if let Some(class) = class_of(&p.variant, q).filter(|c| !c.starts_with("redirect")) {
            return Err(format!(
                "the captured directory {} is not redirected in this form ({class})",
                escape_bytes(q, 60)
            ));
        }
        if class_of(&p.variant, q).is_none() {
            continue;
        }
        shown.push((q.to_vec(), p));
    }
    if shown.len() < cfg.min_pairs.max(1) {
        return Err("fewer than two captured directories were redirected in this form".into());
    }
    let (q0, p0) = shown.first().ok_or("no redirect")?;
    let header = p0
        .variant
        .headers
        .iter()
        .position(|h| h.name == b"location")
        .ok_or("the redirect names no Location")?;
    let base = redirect_shape(&p0.variant, q0, header);
    if base.is_none() {
        return Err("the Location does not name the path".into());
    }
    for (q, p) in &shown {
        if p.variant.headers.iter().position(|h| h.name == b"location") != Some(header)
            || redirect_shape(&p.variant, q, header) != base
        {
            return Err("the captured directory redirects differ in more than the path".into());
        }
    }
    Ok(DirRule {
        provider: p0.variant.clone(),
        path: q0.clone(),
        member: (p0.probe, p0.exchange),
        header,
        latency: p0.latency.clone(),
        pairs: shown.iter().map(|(_, p)| (p.probe, p.exchange)).collect(),
    })
}

/// Derives the forms, directory redirects, conditional answers and class rules the captures
/// support.
pub(crate) fn derive(input: &Input<'_>) -> Derived {
    let cfg = &input.cfg.derive;
    let mut out = Derived::default();
    if !cfg.enabled || !input.cfg.forms.enabled {
        return out;
    }
    let (surfaces, spellings, unknown) = collect(input);
    if cfg.canonical {
        let learned = canonical::learn(&spellings);
        out.canonical = learned.spec;
        out.report.notes.extend(learned.notes);
    }
    let two_surfaces = surfaces.len() > 1;
    // Per surface, the paths a rule for missing ones must leave alone.
    let mut elsewhere: BTreeMap<bool, BTreeSet<Vec<u8>>> = BTreeMap::new();
    let answered = Answered::of(input.routes);
    let mut pending: Vec<Pending> = Vec::new();
    let mut methods: Vec<MethodSeen> = Vec::new();
    if cfg.conditional {
        derive_conditional(&surfaces, &answered, cfg, &mut pending, &mut out.report);
        ranges::derive(
            input,
            &surfaces,
            &answered,
            cfg,
            &mut pending,
            &mut out.report,
        );
    }
    for (&surface, captured) in &surfaces {
        let mut resources = captured.clone();
        for (t, r) in &mut resources {
            r.routed = answered.targets.contains(t);
        }
        let classes: HashMap<Vec<u8>, String> = resources
            .iter()
            .filter_map(|(t, r)| Some((t.clone(), resource_class(r, t, None)?)))
            .collect();
        let forms: BTreeSet<Form> = resources
            .values()
            .flat_map(|r| {
                r.cells
                    .iter()
                    .filter(|(_, c)| c.plain.is_some())
                    .map(|(f, _)| f.clone())
            })
            .collect();

        // Directories asked without their slash.
        let mut synthetic: BTreeMap<Vec<u8>, Resource> = BTreeMap::new();
        if cfg.directories {
            let dirs = directories(&resources, &classes, &surfaces);
            let mut n = 0usize;
            let mut shown: BTreeSet<String> = BTreeSet::new();
            // Redirects to a directory no request with its slash answers.
            let mut unanswered: BTreeSet<String> = BTreeSet::new();
            for form in &forms {
                let rule = match dir_rule(&resources, &dirs, form, None, cfg) {
                    Ok(r) => r,
                    Err(e) => {
                        if resources.values().any(|r| r.cells.contains_key(form)) {
                            bump(&mut out.report.refused, &format!("directory: {e}"));
                        }
                        continue;
                    }
                };
                for d in &dirs {
                    let Some(q) = d.strip_suffix(b"/") else {
                        continue;
                    };
                    if !plain_path(q)
                        || answered.covers(form, q, surface)
                        || resources.get(q).is_some_and(|r| r.cells.contains_key(form))
                    {
                        continue;
                    }
                    n = n.saturating_add(1);
                    let var = format!("dir{}{n}", u8::from(surface));
                    let Some(rx) = input
                        .probes
                        .get(rule.member.0)
                        .and_then(|p| p.runs.first())
                        .map(|r| r.rx.as_slice())
                    else {
                        continue;
                    };
                    let Some(variant) = redirect_to(&rule, rx, q, &var) else {
                        bump(
                            &mut out.report.refused,
                            "directory: the redirect's own path cannot be told from its text",
                        );
                        continue;
                    };
                    let matcher = MatchSpec::Exact(rsh_profile::spec::ExactMatchSpec {
                        method: ByteLit(form.0.clone()),
                        target: ByteLit(q.to_vec()),
                    });
                    shown.insert(escape_bytes(q, 60));
                    if !answered.targets.contains(d) {
                        unanswered.insert(escape_bytes(d, 60));
                    }
                    bump(&mut out.report.derived, "directory redirect");
                    synthetic
                        .entry(q.to_vec())
                        .or_default()
                        .cells
                        .entry(form.clone())
                        .or_default()
                        .plain = Some(Point {
                        variant: variant.clone(),
                        probe: rule.member.0,
                        exchange: rule.member.1,
                        matcher: matcher.clone(),
                        latency: rule.latency.clone(),
                    });
                    pending.push(Pending {
                        matcher,
                        when: Vec::new(),
                        priority: 0,
                        form: form.1.clone(),
                        surface,
                        variant,
                        latency: rule.latency.clone(),
                        source: rule.member,
                        rule: format!(
                            "a directory asked without its slash redirects ({})",
                            form_words(form)
                        ),
                        pairs: rule.pairs.iter().map(|&m| (rule.member, m)).collect(),
                        interim_from: Vec::new(),
                        class_rule: false,
                    });
                }
            }
            if !shown.is_empty() {
                out.report.notes.push(format!(
                    "{}: {} director(ies) redirect without their slash: {}",
                    if surface { "TLS" } else { "clear" },
                    shown.len(),
                    shown.into_iter().collect::<Vec<_>>().join(" ")
                ));
            }
            if !unanswered.is_empty() {
                out.report.notes.push(format!(
                    "{}: {} of these redirects lead to a directory no capture asked with its \
                     slash, which the replica answers as a missing path: {}",
                    if surface { "TLS" } else { "clear" },
                    unanswered.len(),
                    unanswered.into_iter().collect::<Vec<_>>().join(" ")
                ));
            }
        }

        // Forms of captured (and redirecting) resources.
        let mut rules = Rules {
            resources: &resources,
            classes: &classes,
            cfg,
            known: BTreeMap::new(),
        };
        let targets: BTreeSet<&Vec<u8>> = resources
            .iter()
            .filter(|(_, r)| r.routed)
            .map(|(t, _)| t)
            .chain(synthetic.keys())
            .collect();
        for target in targets {
            let cells: Vec<(&Form, &Cell)> = [resources.get(target), synthetic.get(target)]
                .into_iter()
                .flatten()
                .flat_map(|r| r.cells.iter())
                .collect();
            let class = classes.get(target).cloned().or_else(|| {
                cells
                    .iter()
                    .find_map(|(_, c)| c.plain.as_ref())
                    .and_then(|p| class_of(&p.variant, target))
                    .filter(|c| c.starts_with("redirect"))
            });
            let Some(class) = class else {
                continue;
            };
            let sources: Vec<(&Form, &Point)> = cells
                .iter()
                .filter_map(|(f, c)| c.plain.as_ref().map(|p| (*f, p)))
                .collect();
            for to in &forms {
                if cells.iter().any(|(f, _)| *f == to) || answered.covers(to, target, surface) {
                    continue;
                }
                let predicted = predict(
                    &mut |from| rules.get(&class, from, to).clone(),
                    &sources,
                    to,
                );
                let p = match predicted {
                    Ok(p) => p,
                    Err(e) => {
                        bump(&mut out.report.refused, &e);
                        continue;
                    }
                };
                let matcher = if p.from.0 == to.0 {
                    p.point.matcher.clone()
                } else {
                    MatchSpec::Exact(rsh_profile::spec::ExactMatchSpec {
                        method: ByteLit(to.0.clone()),
                        target: ByteLit(target.clone()),
                    })
                };
                bump(&mut out.report.derived, &axes(&p.from, to));
                let source = (p.point.probe, p.point.exchange);
                pending.push(Pending {
                    matcher,
                    when: Vec::new(),
                    priority: 0,
                    form: to.1.clone(),
                    surface,
                    variant: p.variant,
                    latency: p.point.latency.clone(),
                    source,
                    rule: format!("{class}: {} as {}", form_words(to), form_words(&p.from)),
                    pairs: p.rule.pairs.clone(),
                    interim_from: vec![p.rule.provider_member],
                    class_rule: false,
                });
            }
        }

        // Class rules of missing paths and of other families.
        let existing: BTreeSet<Vec<u8>> = surfaces
            .values()
            .flat_map(|s| s.iter())
            .filter(|(t, _)| classes.get(*t).is_some_and(|c| !c.starts_with("error 404")))
            .map(|(t, _)| t.split(|&c| c == b'?').next().unwrap_or(t).to_vec())
            .chain(synthetic.keys().cloned())
            .collect();
        derive_classes(
            input,
            surface,
            &forms,
            &existing,
            &mut rules,
            two_surfaces,
            &mut pending,
            &mut out.report,
        );
        elsewhere.insert(surface, existing);

        methods.extend(methods_seen(input, surface, &resources, &classes, &unknown));

        held_out(&resources, cfg, &mut out.report);
        if cfg.directories {
            held_out_directories(&resources, &classes, &surfaces, cfg, &mut out.report);
        }
    }
    // A query on the other surface's missing paths: once every surface has its own rules.
    if two_surfaces {
        derive_queries(input, &elsewhere, &mut pending, &mut out.report);
    }
    derive_methods(&methods, &mut pending, &mut out.report);
    if !surfaces.is_empty() {
        out.report.notes.push(
            "held out measures changes of form and directory redirects only: conditional \
             requests, parts, class rules of missing paths, methods on any path and spellings \
             are not held out"
                .into(),
        );
    }
    out.routes = assemble(input, pending, two_surfaces);
    out.report.routes = out.routes.len();
    out
}

/// A target, its answer and its answer to the conditional request.
type Shown<'a> = (&'a [u8], &'a Point, &'a Point);

/// Whether the plain answer is of a resource that a conditional request can be about: it sent
/// the whole of it (200) with the validator.
fn has_validator(plain: &Point, validator: &[u8]) -> bool {
    status_code(&plain.variant) == Some(200) && plain.variant.header(validator, 0).is_some()
}

/// The condition of a derived conditional route: what a request of `asked` sends in `header`.
fn conditional_when(plain: &Point, header: &[u8], asked: Asked) -> Option<ConditionSpec> {
    let (validator, _) = compared(header)?;
    let name = std::str::from_utf8(header).ok()?;
    let any = || {
        validators::value_condition(
            name,
            &[ValuePieceSpec::Literal(ByteLit(b"*".to_vec()))],
            false,
        )
    };
    match asked {
        Asked::Quotes => plain.variant.quoted(header, validator),
        Asked::Any => any(),
        Asked::Other => Some(ConditionSpec::All(vec![
            ConditionSpec::Header(HeaderCondSpec {
                name: ByteLit(header.to_vec()),
                name_case_sensitive: false,
                present: Some(true),
                value: None,
                occurrence: OccurrenceSpec::First,
                count: None,
            }),
            ConditionSpec::Not(Box::new(any()?)),
            // Nor the tag itself, alone or in a list.
            ConditionSpec::Not(Box::new(plain.variant.quoted_in_list(header, validator)?)),
            ConditionSpec::Not(Box::new(plain.variant.quoted(header, validator)?)),
        ])),
    }
}

/// The words of a conditional request.
fn asked_words(header: &[u8], asked: Asked) -> String {
    let what = match asked {
        Asked::Quotes => "quoting the validator",
        Asked::Any => "holding `*`",
        Asked::Other => "holding another tag",
    };
    format!("{} {what}", String::from_utf8_lossy(header))
}

/// The answers of conditional requests, for every resource that sends the validator.
///
/// What a conditional request changes is learned from resources asked both ways, in one form and
/// on either surface; it is applied to the plain answers of the same method and version in every
/// `Connection` and `Host` form, unless a captured conditional request of that form answers
/// otherwise.
fn derive_conditional(
    surfaces: &Surfaces,
    answered: &Answered,
    cfg: &DeriveConfig,
    pending: &mut Vec<Pending>,
    report: &mut DerivationReport,
) {
    // (header, what it holds, form) -> pairs (plain, conditional) with their resource.
    type Key = (Vec<u8>, Asked, Form);
    let mut shown: BTreeMap<Key, Vec<Shown<'_>>> = BTreeMap::new();
    for resources in surfaces.values() {
        for (target, r) in resources {
            for (form, cell) in &r.cells {
                if form.0 != b"GET" && form.0 != b"HEAD" {
                    continue;
                }
                let Some(plain) = &cell.plain else {
                    continue;
                };
                for c in &cell.conditional {
                    let Some((validator, _)) = compared(&c.header) else {
                        continue;
                    };
                    if !has_validator(plain, validator) {
                        continue;
                    }
                    shown
                        .entry((c.header.clone(), c.asked, form.clone()))
                        .or_default()
                        .push((target.as_slice(), plain, &c.point));
                }
            }
        }
    }
    // (surface, target, form, header, asked) already derived.
    type Done = (bool, Vec<u8>, Form, Vec<u8>, Asked);
    let mut done: BTreeSet<Done> = BTreeSet::new();
    // What a change does to a connection that would persist is only seen where it was asked
    // on one; a request that closes the connection says nothing about it.
    let persists = |v: &Variant| v.connection == ConnectionSpec::KeepAlive;
    let persisted = |header: &[u8], asked: Asked, form: &Form| -> Vec<&ConnectionSpec> {
        shown
            .iter()
            .filter(|((h, a, f), _)| {
                h == header && *a == asked && f.0 == form.0 && f.1.version == form.1.version
            })
            .flat_map(|(_, pairs)| pairs)
            .filter(|(_, a, _)| persists(&a.variant))
            .map(|(_, _, b)| &b.variant.connection)
            .collect()
    };
    // The changes that were seen on such a connection first: their answers are the ones to
    // carry to the other forms in which the connection persists.
    let mut ordered_keys: Vec<(&Key, &Vec<Shown<'_>>)> = shown.iter().collect();
    ordered_keys.sort_by_key(|(_, pairs)| !pairs.iter().any(|(_, a, _)| persists(&a.variant)));
    for ((header, asked, form), pairs) in ordered_keys {
        let (header, asked) = (header.as_slice(), *asked);
        let Some((validator, _)) = compared(header) else {
            continue;
        };
        let name = format!(
            "conditional {} ({})",
            asked_words(header, asked),
            form_words(form)
        );
        let distinct: BTreeSet<&[u8]> = pairs
            .iter()
            .filter(|(_, a, _)| a.variant.body.is_some())
            .map(|(_, a, _)| a.variant.body_canon().as_bytes())
            .collect();
        let variants: Vec<(&Variant, &Variant)> = pairs
            .iter()
            .map(|(_, a, b)| (&a.variant, &b.variant))
            .collect();
        let delta = if distinct.len() < cfg.min_pairs.max(1) {
            Err("fewer than two different resources were asked conditionally".to_owned())
        } else {
            Delta::learn(&variants)
        };
        let delta = match delta {
            Ok(d) => d,
            Err(e) => {
                bump(&mut report.refused, &format!("{name}: {e}"));
                report.notes.push(format!("{name}: refused: {e}"));
                continue;
            }
        };
        let Some((_, _, provider)) = pairs.first() else {
            continue;
        };
        if variants
            .iter()
            .any(|(a, b)| !matches!(delta.apply(a, &provider.variant), Ok(v) if v.meaning() == b.meaning()))
        {
            report
                .notes
                .push(format!("{name}: refused: the change does not give back its pairs"));
            continue;
        }
        // The same answer for such a request is no change.
        if variants.iter().all(|(a, b)| a.meaning() == b.meaning()) {
            continue;
        }
        // The other forms of the method and version the change is carried to, unless a
        // captured request of such a form was answered otherwise.
        let carried: BTreeSet<&Form> = surfaces
            .values()
            .flat_map(|s| s.values())
            .flat_map(|r| r.cells.keys())
            .filter(|f| {
                f.0 == form.0
                    && f.1.version == form.1.version
                    && f.1.expect == form.1.expect
                    && f.1.body == form.1.body
                    && matches!(f.1.host, HostForm::Name | HostForm::Address)
            })
            .filter(|f| {
                *f == form
                    || shown
                        .get(&(header.to_vec(), asked, (*f).clone()))
                        .is_none_or(|other| {
                            other.iter().all(|(_, a, b)| {
                                matches!(delta.apply(&a.variant, &provider.variant),
                                Ok(v) if v.meaning() == b.variant.meaning())
                            })
                        })
            })
            .collect();
        // The captured form first: it needs no carrying.
        let mut ordered: Vec<&Form> = carried.into_iter().collect();
        ordered.sort_by_key(|f| (*f != form, (*f).clone()));
        let mut count = 0usize;
        let mut contradicted = 0usize;
        for (&surface, resources) in surfaces {
            for (target, r) in resources {
                if !answered.targets.contains(target) {
                    continue;
                }
                for &to in &ordered {
                    let Some(cell) = r.cells.get(to) else {
                        continue;
                    };
                    let Some(plain) = &cell.plain else {
                        continue;
                    };
                    // A captured request covers what it was asked with: the validator or `*`
                    // as such, but of the other tags only the one sent.
                    if !has_validator(plain, validator)
                        || (asked != Asked::Other
                            && cell
                                .conditional
                                .iter()
                                .any(|c| c.header == header && c.asked == asked))
                        || done.contains(&(
                            surface,
                            target.clone(),
                            to.clone(),
                            header.to_vec(),
                            asked,
                        ))
                    {
                        continue;
                    }
                    let Some(cond) = conditional_when(plain, header, asked) else {
                        continue;
                    };
                    let Ok(variant) = delta.apply(&plain.variant, &provider.variant) else {
                        continue;
                    };
                    if persists(&plain.variant)
                        && persisted(header, asked, to)
                            .iter()
                            .any(|&seen| *seen != variant.connection)
                    {
                        contradicted = contradicted.saturating_add(1);
                        continue;
                    }
                    done.insert((surface, target.clone(), to.clone(), header.to_vec(), asked));
                    let priority = answered.top_priority(&to.0, target).saturating_add(1);
                    count = count.saturating_add(1);
                    bump(&mut report.derived, "conditional");
                    pending.push(Pending {
                        matcher: plain.matcher.clone(),
                        when: vec![cond],
                        priority,
                        form: to.1.clone(),
                        surface,
                        variant,
                        latency: plain.latency.clone(),
                        source: (plain.probe, plain.exchange),
                        rule: name.clone(),
                        pairs: pairs
                            .iter()
                            .map(|(_, a, b)| ((a.probe, a.exchange), (b.probe, b.exchange)))
                            .collect(),
                        interim_from: Vec::new(),
                        class_rule: false,
                    });
                }
            }
        }
        report
            .notes
            .push(format!("{name}: {count} more answer(s) derived"));
        if contradicted > 0 {
            report.notes.push(format!(
                "{name}: {contradicted} answer(s) refused: asked on a persistent connection, \
                 the change left it otherwise"
            ));
        }
    }
}

/// The `Method` and `Version` a class rule's conditions name.
fn named(when: Option<&ConditionSpec>) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let (mut method, mut version) = (None, None);
    let items: &[ConditionSpec] = match when {
        Some(ConditionSpec::All(v)) => v,
        _ => &[],
    };
    for c in items {
        match c {
            ConditionSpec::Method(m) => method = m.equals.as_ref().map(|b| b.0.clone()),
            ConditionSpec::Version(m) => version = m.equals.as_ref().map(|b| b.0.clone()),
            _ => {}
        }
    }
    (method, version)
}

/// Extends the accepted class rules to the forms they do not answer, by the changes the
/// captured resources of their class show.
#[allow(clippy::too_many_arguments)]
fn derive_classes(
    input: &Input<'_>,
    surface: bool,
    forms: &BTreeSet<Form>,
    existing: &BTreeSet<Vec<u8>>,
    rules: &mut Rules<'_>,
    two_surfaces: bool,
    pending: &mut Vec<Pending>,
    report: &mut DerivationReport,
) {
    // What some class rule already answers: its method, what else it asks of the request, and
    // its forms.
    let mut claimed: Vec<(Option<Vec<u8>>, String, Vec<FormSpec>)> = Vec::new();
    for r in input.routes {
        // A rule of the other surface claims nothing here.
        if matches!(r.matcher, MatchSpec::Class(_))
            && surface_condition(r.when.as_ref()) != Some(!surface)
        {
            claimed.push((
                named(r.when.as_ref()).0,
                asks(r.when.as_ref()),
                r.forms.clone(),
            ));
        }
    }
    for (rid, ci, emitted) in input.classes {
        let Some(route) = input
            .routes
            .iter()
            .find(|r| &r.id == rid && matches!(r.matcher, MatchSpec::Class(_)))
        else {
            continue;
        };
        let (Some(method), _) = named(route.when.as_ref()) else {
            continue;
        };
        if route.forms.is_empty() || surface_condition(route.when.as_ref()) == Some(!surface) {
            continue;
        }
        let Some(c) = input.cands.get(*ci) else {
            continue;
        };
        let Some(p) = input.probes.get(c.probe) else {
            continue;
        };
        let Some(run) = p.runs.first() else {
            continue;
        };
        // The exemplar's surface speaks for a rule both surfaces share.
        if two_surfaces
            && surface_condition(route.when.as_ref()).is_none()
            && run.run.tls.is_empty() == surface
        {
            continue;
        }
        let run_ref = RunRef {
            source: p.src,
            capture: p.meta.id.clone(),
            run: run.run.run.clone(),
        };
        let Some(variant) = Variant::of(emitted, &c.vars, c.before_body, *ci, &run_ref) else {
            continue;
        };
        let Some(class) = class_of(&variant, b"") else {
            continue;
        };
        let have: Vec<Form> = route
            .forms
            .iter()
            .map(|f| (method.clone(), f.clone()))
            .collect();
        let point = Point {
            variant,
            probe: c.probe,
            exchange: c.exchange,
            matcher: route.matcher.clone(),
            latency: route.latency.clone(),
        };
        let sources: Vec<(&Form, &Point)> = have.iter().map(|f| (f, &point)).collect();
        for to in forms {
            let asked = asks(route.when.as_ref());
            if have.contains(to)
                || claimed.iter().any(|(m, a, fs)| {
                    m.as_ref().is_none_or(|m| *m == to.0)
                        && *a == asked
                        && (fs.is_empty() || fs.contains(&to.1))
                })
            {
                continue;
            }
            let p = match predict(
                &mut |from| rules.get(&class, from, to).clone(),
                &sources,
                to,
            ) {
                Ok(p) => p,
                Err(e) => {
                    bump(&mut report.refused, &format!("missing path: {e}"));
                    continue;
                }
            };
            let Some(mut when) = class_when(route.when.as_ref(), to) else {
                continue;
            };
            // A rule for missing paths never answers for a path that exists.
            if class == "error 404" && !existing.is_empty() {
                when.push(ConditionSpec::Not(Box::new(ConditionSpec::Path(
                    BytesMatchSpec {
                        one_of: Some(existing.iter().map(|p| ByteLit(p.clone())).collect()),
                        ..BytesMatchSpec::default()
                    },
                ))));
            }
            bump(
                &mut report.derived,
                &format!("missing path: {}", axes(&p.from, to)),
            );
            pending.push(Pending {
                matcher: MatchSpec::Class(ClassMatchSpec {
                    validated: true,
                    validation: Some("derived from captured pairs of request forms".into()),
                }),
                when,
                priority: route.priority,
                form: to.1.clone(),
                surface,
                variant: p.variant,
                latency: route.latency.clone(),
                source: (c.probe, c.exchange),
                rule: format!("{rid}: {} as {}", form_words(to), form_words(&p.from)),
                pairs: p.rule.pairs.clone(),
                interim_from: vec![p.rule.provider_member],
                class_rule: true,
            });
        }
    }
}

/// A rule for missing paths, captured or derived, in one form.
struct Missing {
    /// The surface whose captures show it.
    surface: bool,
    /// The one surface it answers on; `None`: both.
    only: Option<bool>,
    method: Vec<u8>,
    form: FormSpec,
    matcher: MatchSpec,
    /// Everything the rule asks, the surface apart.
    when: Vec<ConditionSpec>,
    priority: i32,
    latency: Option<String>,
    variant: Variant,
    member: (usize, usize),
    /// The captured rule, or what derived it.
    name: String,
    pairs: Vec<((usize, usize), (usize, usize))>,
    interim_from: Vec<(usize, usize)>,
}

impl Missing {
    /// Whether the rule asks that there be no query (`Some(true)`), says nothing of the query
    /// (`Some(false)`) or asks for one (`None`).
    fn without_query(&self) -> Option<bool> {
        takes_query(&self.when)
    }

    /// What the rule asks besides its method, version and query.
    fn asks_besides_query(&self) -> String {
        self.when
            .iter()
            .filter(|c| {
                !matches!(
                    c,
                    ConditionSpec::Method(_)
                        | ConditionSpec::Version(_)
                        | ConditionSpec::QueryPresent(_)
                        | ConditionSpec::Not(_)
                )
            })
            .map(|c| format!("{c:?};"))
            .collect()
    }

    /// Whether `self` and `other` send the same, as far as one request on a new connection
    /// shows.
    fn answers_like(&self, other: &Missing) -> bool {
        at_first_request(&self.variant.meaning()) == at_first_request(&other.variant.meaning())
    }

    /// Whether `self` and `other` answer the same requests but for the query, differently.
    fn contradicts(&self, other: &Missing) -> bool {
        self.method == other.method
            && self.form == other.form
            && self.asks_besides_query() == other.asks_besides_query()
            && !self.answers_like(other)
    }
}

/// `meaning` with every count of the requests of a session written as the first request gets
/// it. A rule captured from one request writes that value as it is (`Keep-Alive: max=100`),
/// a rule learned where the position was seen to count writes the count: the two do not
/// disagree.
fn at_first_request(meaning: &str) -> String {
    let mut out = String::new();
    let mut rest = meaning;
    while let Some((before, after)) = rest.split_once("${request_count(") {
        let Some((args, behind)) = after.split_once(")}") else {
            break;
        };
        let (mut offset, mut floor, mut counted) = (Some(1i64), None, true);
        for arg in args.split(',').filter(|a| !a.trim().is_empty()) {
            match arg.split_once('=').map(|(n, v)| (n.trim(), v.trim())) {
                Some(("offset", v)) => offset = v.parse().ok(),
                Some(("floor", v)) => floor = v.parse().ok(),
                Some(("step", _) | ("scope", "session")) => {}
                // A count over more than one session does not start anew with it.
                _ => counted = false,
            }
        }
        out.push_str(before);
        match offset.filter(|_| counted) {
            Some(o) => out.push_str(&floor.map_or(o, |f: i64| o.max(f)).to_string()),
            None => {
                out.push_str("${request_count(");
                out.push_str(args);
                out.push_str(")}");
            }
        }
        rest = behind;
    }
    out.push_str(rest);
    out
}

fn conditions(when: Option<&ConditionSpec>) -> &[ConditionSpec] {
    match when {
        Some(ConditionSpec::All(v)) => v,
        _ => &[],
    }
}

/// How a rule with these conditions takes a query, as [`Missing::without_query`].
fn takes_query(when: &[ConditionSpec]) -> Option<bool> {
    if when.contains(&ConditionSpec::QueryPresent(false)) {
        return Some(true);
    }
    let asks = when
        .iter()
        .any(|c| matches!(c, ConditionSpec::QueryPresent(_) | ConditionSpec::Query(_)));
    (!asks).then_some(false)
}

/// The captured class rules for missing paths, on every surface they answer.
fn missing_rules(input: &Input<'_>) -> Vec<Missing> {
    let mut out = Vec::new();
    for (rid, ci, emitted) in input.classes {
        let found = || {
            let route = input
                .routes
                .iter()
                .find(|r| &r.id == rid && matches!(r.matcher, MatchSpec::Class(_)))?;
            let c = input.cands.get(*ci)?;
            let p = input.probes.get(c.probe)?;
            let run = p.runs.first()?;
            let run_ref = RunRef {
                source: p.src,
                capture: p.meta.id.clone(),
                run: run.run.run.clone(),
            };
            let variant = Variant::of(emitted, &c.vars, c.before_body, *ci, &run_ref)?;
            (status_code(&variant) == Some(404)).then_some((
                route,
                c,
                variant,
                named(route.when.as_ref()).0?,
            ))
        };
        let Some((route, c, variant, method)) = found() else {
            continue;
        };
        let only = surface_condition(route.when.as_ref());
        let captured_on_tls = input
            .probes
            .get(c.probe)
            .and_then(|p| p.runs.first())
            .is_some_and(|r| !r.run.tls.is_empty());
        for form in &route.forms {
            out.push(Missing {
                surface: only.unwrap_or(captured_on_tls),
                only,
                method: method.clone(),
                form: form.clone(),
                matcher: route.matcher.clone(),
                when: conditions(route.when.as_ref())
                    .iter()
                    .filter(|c| !matches!(c, ConditionSpec::Tls(_)))
                    .cloned()
                    .collect(),
                priority: route.priority,
                latency: route.latency.clone(),
                variant: variant.clone(),
                member: (c.probe, c.exchange),
                name: route.id.clone(),
                pairs: Vec::new(),
                interim_from: vec![(c.probe, c.exchange)],
            });
        }
    }
    out
}

/// The class rules for missing paths derived so far.
fn derived_missing(pending: &[Pending]) -> Vec<Missing> {
    pending
        .iter()
        .filter(|p| p.class_rule && status_code(&p.variant) == Some(404))
        .filter_map(|p| {
            let method = p.when.iter().find_map(|c| match c {
                ConditionSpec::Method(m) => m.equals.as_ref().map(|b| b.0.clone()),
                _ => None,
            })?;
            Some(Missing {
                surface: p.surface,
                only: Some(p.surface),
                method,
                form: p.form.clone(),
                matcher: p.matcher.clone(),
                when: p.when.clone(),
                priority: p.priority,
                latency: p.latency.clone(),
                variant: p.variant.clone(),
                member: p.source,
                name: p.rule.clone(),
                pairs: p.pairs.clone(),
                interim_from: p.interim_from.clone(),
            })
        })
        .collect()
}

/// The methods a capture asked of a missing path with a query, and on which surface.
fn queries_asked(input: &Input<'_>) -> BTreeSet<(bool, Vec<u8>)> {
    let mut out = BTreeSet::new();
    for p in input.probes {
        let Some(run) = p.runs.first() else {
            continue;
        };
        for (e, msg) in p.exchanges.first().into_iter().flatten().zip(&p.msgs) {
            let missing = run
                .rx
                .get(msg.range.clone())
                .and_then(|answer| answer.split(|&c| c == b' ').nth(1))
                .is_some_and(|code| code.starts_with(b"404"));
            if missing && e.view.target.contains(&b'?') {
                out.insert((!run.run.tls.is_empty(), e.view.method.to_vec()));
            }
        }
    }
    out
}

/// Missing paths asked with a query, on a surface where no capture asked that. When the rules of
/// the other surface (captured or derived) that take any query send exactly what its rules
/// without one send, and none of the same requests sends something else, the query changes
/// nothing there: this surface's own rules without a query are then given the requests with one.
fn derive_queries(
    input: &Input<'_>,
    existing: &BTreeMap<bool, BTreeSet<Vec<u8>>>,
    pending: &mut Vec<Pending>,
    report: &mut DerivationReport,
) {
    let mut rules = missing_rules(input);
    rules.extend(derived_missing(pending));
    let asked = queries_asked(input);
    type Pair = ((usize, usize), (usize, usize));
    let mut added = Vec::new();
    for (&surface, existing) in existing {
        let methods: BTreeSet<&[u8]> = rules.iter().map(|r| r.method.as_slice()).collect();
        for method in methods {
            // This surface was asked a query itself: its own rules say what one gets.
            if asked.contains(&(surface, method.to_vec())) {
                continue;
            }
            // What the other surface's captures show, directly or derived.
            let other = || {
                rules
                    .iter()
                    .filter(|r| r.surface != surface && r.method == method)
            };
            let mut ignored: Option<Pair> = None;
            let mut contradicted = false;
            for any in other().filter(|r| r.without_query() == Some(false)) {
                for plain in other().filter(|r| r.without_query() == Some(true)) {
                    contradicted |= any.contradicts(plain);
                    if any.form == plain.form && any.answers_like(plain) {
                        ignored.get_or_insert((plain.member, any.member));
                    }
                }
            }
            let name = format!("missing path: query ({})", escape_bytes(method, 16));
            let Some(pair) = ignored.filter(|_| !contradicted) else {
                if contradicted {
                    bump(
                        &mut report.refused,
                        &format!("{name}: a query changes the answer of the other surface"),
                    );
                }
                continue;
            };
            // This surface's own rules without a query, for the requests with one.
            for r in rules.iter().filter(|r| {
                r.method == method
                    && r.only.is_none_or(|s| s == surface)
                    && r.without_query() == Some(true)
            }) {
                let mut when: Vec<ConditionSpec> = r
                    .when
                    .iter()
                    .map(|c| match c {
                        ConditionSpec::QueryPresent(false) => ConditionSpec::QueryPresent(true),
                        other => other.clone(),
                    })
                    .collect();
                let elsewhere = ConditionSpec::Not(Box::new(ConditionSpec::Path(BytesMatchSpec {
                    one_of: Some(existing.iter().map(|p| ByteLit(p.clone())).collect()),
                    ..BytesMatchSpec::default()
                })));
                if !existing.is_empty() && !when.contains(&elsewhere) {
                    when.push(elsewhere);
                }
                bump(&mut report.derived, &name);
                added.push(Pending {
                    matcher: r.matcher.clone(),
                    when,
                    priority: r.priority.saturating_add(1),
                    form: r.form.clone(),
                    surface,
                    variant: r.variant.clone(),
                    latency: r.latency.clone(),
                    source: r.member,
                    rule: format!("{}, with a query", r.name),
                    pairs: r.pairs.iter().copied().chain([pair]).collect(),
                    interim_from: r.interim_from.clone(),
                    class_rule: true,
                });
            }
        }
    }
    pending.append(&mut added);
}

/// One captured answer of a method: the path it was asked of (`None`: a drawn one), whether
/// the site has that path, and the answer.
type MethodAnswer<'a> = (Option<&'a [u8]>, Option<bool>, &'a Point);

/// What one surface shows of the answers to a method other than `GET` and `HEAD`.
struct MethodSeen {
    surface: bool,
    method: Vec<u8>,
    /// Why this surface alone does not show that the path is ignored.
    alone: Option<String>,
    /// Whether every path captured in a form was answered alike.
    consistent: bool,
    /// Per form: what a rule asks of a request, and the captured answer it gives.
    forms: BTreeMap<FormSpec, (Vec<ConditionSpec>, Point)>,
}

/// What a surface shows of each method: whether every captured path, one the site has and one
/// it does not in at least one form, was answered alike.
fn methods_seen(
    input: &Input<'_>,
    surface: bool,
    resources: &BTreeMap<Vec<u8>, Resource>,
    classes: &HashMap<Vec<u8>, String>,
    unknown: &[Unknown],
) -> Vec<MethodSeen> {
    let mut answers: BTreeMap<&[u8], BTreeMap<&Form, Vec<MethodAnswer<'_>>>> = BTreeMap::new();
    for (target, r) in resources {
        // A query may be part of what decides.
        if target.contains(&b'?') {
            continue;
        }
        let has = classes.get(target).map(|c| !c.starts_with("error 404"));
        for (form, cell) in &r.cells {
            if let Some(plain) = &cell.plain {
                answers
                    .entry(form.0.as_slice())
                    .or_default()
                    .entry(form)
                    .or_default()
                    .push((Some(target.as_slice()), has, plain));
            }
        }
    }
    for u in unknown.iter().filter(|u| u.surface == surface) {
        answers
            .entry(u.form.0.as_slice())
            .or_default()
            .entry(&u.form)
            .or_default()
            .push((None, Some(false), &u.point));
    }
    let observed: BTreeSet<String> = input
        .probes
        .iter()
        .flat_map(|p| p.exchanges.iter().flatten())
        .flat_map(|e| e.view.anomalies.iter().cloned())
        .collect();
    let bad_escape = input
        .probes
        .iter()
        .flat_map(|p| p.exchanges.iter().flatten())
        .any(|e| general::has_bad_escape(split_target(&e.view.target).0));
    let mut out = Vec::new();
    for (method, forms) in answers {
        // What a `GET` or `HEAD` answers is what the path holds.
        if method == b"GET" || method == b"HEAD" {
            continue;
        }
        // The missing and the existing side by side in one form.
        let independent = forms.values().any(|all| {
            all.iter().any(|a| a.1 == Some(false)) && all.iter().any(|a| a.1 == Some(true))
        });
        let differs = forms.values().find(|all| {
            all.iter()
                .map(|a| a.2.variant.meaning())
                .collect::<BTreeSet<_>>()
                .len()
                > 1
        });
        let alone = match differs {
            _ if !independent => {
                Some("not asked of a missing and an existing path in one form".to_owned())
            }
            Some(all) => {
                let paths: Vec<String> = all
                    .iter()
                    .take(2)
                    .map(|a| escape_bytes(a.0.unwrap_or(b"(drawn)"), 40))
                    .collect();
                Some(format!(
                    "the answer depends on the path ({})",
                    paths.join(", ")
                ))
            }
            None => None,
        };
        let consistent = differs.is_none();
        let mut shown = BTreeMap::new();
        for (form, all) in forms {
            let Some(provider) = all
                .iter()
                .find(|a| a.1 == Some(false))
                .or_else(|| all.first())
                .map(|a| a.2)
            else {
                continue;
            };
            let views: Vec<_> = all
                .iter()
                .filter_map(|a| {
                    let p = input.probes.get(a.2.probe)?;
                    Some(p.exchanges.first()?.get(a.2.exchange)?.view.clone())
                })
                .collect();
            let mut when = general::class_conditions(&views, &observed, bad_escape);
            // One path asked so far says nothing about the others.
            when.retain(|c| !matches!(c, ConditionSpec::Path(_)));
            shown.insert(form.1.clone(), (when, provider.clone()));
        }
        out.push(MethodSeen {
            surface,
            method: method.to_vec(),
            alone,
            consistent,
            forms: shown,
        });
    }
    out
}

/// A method whose answer does not depend on the path asked: the answer is then given to any
/// path, in the forms captured, behind every other route. A surface that was not asked enough
/// to show it on its own takes the rule of the other one when every answer it did give is that
/// rule's answer.
fn derive_methods(seen: &[MethodSeen], pending: &mut Vec<Pending>, report: &mut DerivationReport) {
    for s in seen {
        let rule = if s.alone.is_none() {
            Some(s)
        } else {
            seen.iter().find(|o| {
                o.surface != s.surface
                    && o.method == s.method
                    && o.alone.is_none()
                    && s.consistent
                    && s.forms.iter().all(|(form, (_, point))| {
                        o.forms
                            .get(form)
                            .is_some_and(|(_, p)| p.variant.meaning() == point.variant.meaning())
                    })
            })
        };
        let name = format!("method {} on any path", escape_bytes(&s.method, 16));
        let Some(rule) = rule else {
            if let Some(why) = &s.alone {
                bump(&mut report.refused, &format!("{name}: {why}"));
            }
            continue;
        };
        for (form, (when, provider)) in &rule.forms {
            bump(&mut report.derived, "method on any path");
            pending.push(Pending {
                matcher: MatchSpec::Class(ClassMatchSpec {
                    validated: true,
                    validation: Some("every captured path was answered alike".into()),
                }),
                when: when.clone(),
                priority: -1,
                form: form.clone(),
                surface: s.surface,
                variant: provider.variant.clone(),
                latency: provider.latency.clone(),
                source: (provider.probe, provider.exchange),
                rule: name.clone(),
                pairs: Vec::new(),
                interim_from: vec![(provider.probe, provider.exchange)],
                class_rule: true,
            });
        }
    }
}

/// What a class rule asks of a request besides its method, version, surface and anomalies.
fn asks(when: Option<&ConditionSpec>) -> String {
    let items: &[ConditionSpec] = match when {
        Some(ConditionSpec::All(v)) => v,
        _ => &[],
    };
    items
        .iter()
        .filter(|c| {
            !matches!(
                c,
                ConditionSpec::Method(_)
                    | ConditionSpec::Version(_)
                    | ConditionSpec::Tls(_)
                    | ConditionSpec::Not(_)
            )
        })
        .map(|c| format!("{c:?};"))
        .collect()
}

/// The conditions of a class rule, for the form `to`.
fn class_when(when: Option<&ConditionSpec>, to: &Form) -> Option<Vec<ConditionSpec>> {
    let eq = |b: Vec<u8>| BytesMatchSpec {
        equals: Some(ByteLit(b)),
        ..BytesMatchSpec::default()
    };
    let Some(ConditionSpec::All(items)) = when else {
        return None;
    };
    Some(
        items
            .iter()
            .filter(|c| {
                // A request without `Host` carries the anomaly its own form implies.
                !(to.1.host == HostForm::Absent
                    && matches!(c, ConditionSpec::Not(inner)
                        if matches!(&**inner, ConditionSpec::Anomaly(a) if a == "missing-host")))
            })
            .filter(|c| !matches!(c, ConditionSpec::Tls(_)))
            .map(|c| match c {
                ConditionSpec::Method(_) => ConditionSpec::Method(eq(to.0.clone())),
                ConditionSpec::Version(_) => ConditionSpec::Version(eq(to.1.version.to_vec())),
                other => other.clone(),
            })
            .collect(),
    )
}

/// The held-out target, the class and the two forms of a rule.
type RuleKey = (Vec<u8>, String, Form, Form);

/// Holds out every captured answer in turn and derives it from the rest.
fn held_out(
    resources: &BTreeMap<Vec<u8>, Resource>,
    cfg: &DeriveConfig,
    report: &mut DerivationReport,
) {
    let classes: HashMap<Vec<u8>, String> = resources
        .iter()
        .filter_map(|(t, r)| Some((t.clone(), resource_class(r, t, None)?)))
        .collect();
    let mut cache: BTreeMap<RuleKey, Result<Rule, String>> = BTreeMap::new();
    for (target, r) in resources.iter().filter(|(_, r)| r.routed) {
        for (to, cell) in &r.cells {
            let Some(truth) = &cell.plain else {
                continue;
            };
            let Some(class) = resource_class(r, target, Some(to)) else {
                continue;
            };
            let sources: Vec<(&Form, &Point)> = r
                .cells
                .iter()
                .filter(|(f, _)| *f != to)
                .filter_map(|(f, c)| c.plain.as_ref().map(|p| (f, p)))
                .collect();
            if sources.is_empty() {
                continue;
            }
            let predicted = predict(
                &mut |from| {
                    cache
                        .entry((target.clone(), class.clone(), from.clone(), to.clone()))
                        .or_insert_with(|| {
                            learn_rule(resources, &classes, &class, from, to, Some(target), cfg)
                        })
                        .clone()
                },
                &sources,
                to,
            );
            match predicted {
                Ok(p) => {
                    let e = report.held_out.entry(axes(&p.from, to)).or_default();
                    if p.variant.meaning() == truth.variant.meaning() {
                        e.correct = e.correct.saturating_add(1);
                    } else {
                        e.wrong = e.wrong.saturating_add(1);
                        if e.wrong <= WRONG_NAMED {
                            report.notes.push(format!(
                                "held out: wrong for {} as {} derived from {} ({class})",
                                escape_bytes(target, 80),
                                form_words(to),
                                form_words(&p.from)
                            ));
                        }
                    }
                }
                Err(_) => {
                    let nearest = sources
                        .iter()
                        .map(|(f, _)| *f)
                        .min_by_key(|f| (distance(f, to), (*f).clone()));
                    if let Some(f) = nearest {
                        let e = report.held_out.entry(axes(f, to)).or_default();
                        e.refused = e.refused.saturating_add(1);
                    }
                }
            }
        }
    }
}

/// Holds out each captured directory redirect in turn and predicts it from the others.
fn held_out_directories(
    resources: &BTreeMap<Vec<u8>, Resource>,
    classes: &HashMap<Vec<u8>, String>,
    surfaces: &Surfaces,
    cfg: &DeriveConfig,
    report: &mut DerivationReport,
) {
    let dirs = directories(resources, classes, surfaces);
    for d in &dirs {
        let Some(q) = d.strip_suffix(b"/") else {
            continue;
        };
        let Some(r) = resources.get(q) else {
            continue;
        };
        for (form, cell) in &r.cells {
            let Some(truth) = cell
                .plain
                .as_ref()
                .filter(|p| class_of(&p.variant, q).is_some_and(|c| c.starts_with("redirect")))
            else {
                continue;
            };
            let e = report
                .held_out
                .entry("directory redirect".into())
                .or_default();
            match dir_rule(resources, &dirs, form, Some(q), cfg) {
                Err(_) => e.refused = e.refused.saturating_add(1),
                Ok(rule)
                    if redirect_shape(&truth.variant, q, rule.header)
                        == redirect_shape(&rule.provider, &rule.path, rule.header) =>
                {
                    e.correct = e.correct.saturating_add(1);
                }
                Ok(_) => e.wrong = e.wrong.saturating_add(1),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(connection: Option<&str>) -> FormSpec {
        let headers = connection
            .map(|c| {
                vec![(
                    bytes::Bytes::from_static(b"Connection"),
                    bytes::Bytes::copy_from_slice(c.as_bytes()),
                )]
            })
            .unwrap_or_default();
        FormSpec::of(
            &bytes::Bytes::from_static(b"HTTP/1.1"),
            &headers,
            &[0, 1024],
        )
    }

    /// A structured response of `headers` and a literal body, spans over `rx`.
    fn variant(status: &str, headers: &[&str], body: Option<&str>, send_body: bool) -> Variant {
        let run = RunRef {
            source: 0,
            capture: "made-up".into(),
            run: "made-up/1".into(),
        };
        let seg = || Seg {
            run: run.clone(),
            spans: Vec::new(),
        };
        let line = |name: &str, text: &str| Line {
            name: name.to_ascii_lowercase().into_bytes(),
            canon: text.to_owned(),
            spec: TemplateSource::Text(text.to_owned()),
            seg: seg(),
        };
        Variant {
            status: line("", status),
            headers: headers
                .iter()
                .map(|h| line(h.split(':').next().unwrap(), h))
                .collect(),
            body: body.map(|b| BodyPart {
                canon: format!("text {b}"),
                spec: BodySpec {
                    text: Some(TemplateSource::Text(b.to_owned())),
                    ..BodySpec::default()
                },
                len: Some(b.len()),
                seg: seg(),
                blobs: Vec::new(),
            }),
            eoh: seg(),
            send_body,
            framing: FramingSpec::ContentLength,
            connection: ConnectionSpec::KeepAlive,
            line_ending: LineEndingSpec::Crlf,
            before_body: None,
            vars: IndexMap::new(),
        }
    }

    fn file(body: &str, connection: &str) -> Variant {
        let len = format!("Content-Length: {}", body.len());
        let conn = format!("Connection: {connection}");
        let etag = format!("ETag: \"{body}\"");
        variant("HTTP/1.1 200 OK", &[&len, &etag, &conn], Some(body), true)
    }

    #[test]
    fn a_count_and_its_first_value_are_one_answer_to_a_first_request() {
        let missing = |keep_alive: &str| Missing {
            surface: false,
            only: None,
            method: b"GET".to_vec(),
            form: form(Some("keep-alive")),
            matcher: MatchSpec::Class(rsh_profile::spec::ClassMatchSpec::default()),
            when: Vec::new(),
            priority: 0,
            latency: None,
            variant: variant("HTTP/1.1 404 Not Found", &[keep_alive], Some("no"), true),
            member: (0, 0),
            name: "made-up".into(),
            pairs: Vec::new(),
            interim_from: Vec::new(),
        };
        let counted = missing("Keep-Alive: max=${request_count(offset=100, step=-1)}");
        assert!(!counted.contradicts(&missing("Keep-Alive: max=100")));
        assert!(counted.contradicts(&missing("Keep-Alive: max=99")));
        assert_eq!(at_first_request("a ${request_count()} b"), "a 1 b");
        assert_eq!(at_first_request("${request_count(offset=2, floor=5)}"), "5");
        // Counted over more than the connection: its first value is not the offset.
        let across = "${request_count(scope=actor, offset=100, step=-1)}";
        assert_eq!(at_first_request(across), across);
        assert_eq!(at_first_request("${request_count("), "${request_count(");
    }

    #[test]
    fn a_change_every_pair_obeys_applies_to_another_resource() {
        let pairs = [
            (file("alpha", "keep-alive"), file("alpha", "close")),
            (
                file("bravo-bravo", "keep-alive"),
                file("bravo-bravo", "close"),
            ),
        ];
        let refs: Vec<(&Variant, &Variant)> = pairs.iter().map(|(a, b)| (a, b)).collect();
        let delta = Delta::learn(&refs).unwrap();
        let got = delta
            .apply(&file("charlie!", "keep-alive"), &pairs[0].1)
            .unwrap();
        assert_eq!(got.meaning(), file("charlie!", "close").meaning());
    }

    #[test]
    fn a_source_unlike_those_of_the_pairs_is_not_changed() {
        // Learned on listings, which carry no validator.
        let close = |body| {
            variant(
                "HTTP/1.1 200 OK",
                &["Connection: close", "Content-Type: text/html"],
                Some(body),
                true,
            )
        };
        let keep = |body| {
            variant(
                "HTTP/1.1 200 OK",
                &["Content-Type: text/html"],
                Some(body),
                true,
            )
        };
        let (a1, b1, a2, b2) = (close("one"), keep("one"), close("two"), keep("two"));
        let delta = Delta::learn(&[(&a1, &b1), (&a2, &b2)]).unwrap();
        // An index page carries one: applying would silently drop it.
        let index = variant(
            "HTTP/1.1 200 OK",
            &[
                "ETag: \"x\"",
                "Connection: close",
                "Content-Type: text/html",
            ],
            Some("three"),
            true,
        );
        assert!(delta.apply(&index, &b1).is_err());
        assert!(delta.apply(&close("four"), &b1).is_ok());
    }

    #[test]
    fn a_head_drops_the_body_and_keeps_the_length() {
        let head = |body: &str| {
            let mut v = file(body, "close");
            v.body = None;
            v.send_body = false;
            v
        };
        let a = [file("alpha", "close"), file("bravo-bravo", "close")];
        let b = [head("alpha"), head("bravo-bravo")];
        let delta = Delta::learn(&[(&a[0], &b[0]), (&a[1], &b[1])]).unwrap();
        assert_eq!(delta.body, BodyOp::Drop);
        let got = delta.apply(&file("charlie!", "close"), &b[0]).unwrap();
        assert_eq!(got.meaning(), head("charlie!").meaning());
        assert!(got.body.is_some(), "the body stays, for the length");
    }

    #[test]
    fn one_contradicting_pair_refuses_the_change() {
        let odd = variant(
            "HTTP/1.1 200 OK",
            &["Content-Length: 1", "ETag: \"x\"", "Connection: upgrade"],
            Some("x"),
            true,
        );
        let pairs = [
            (file("alpha", "keep-alive"), file("alpha", "close")),
            (file("x", "keep-alive"), odd),
        ];
        let refs: Vec<(&Variant, &Variant)> = pairs.iter().map(|(a, b)| (a, b)).collect();
        assert!(Delta::learn(&refs).unwrap_err().contains("connection"));
    }

    #[test]
    fn a_length_that_would_not_match_the_body_is_refused() {
        let gone = |len: usize| {
            variant(
                "HTTP/1.1 405 Not Allowed",
                &[&format!("Content-Length: {len}")],
                Some("no"),
                true,
            )
        };
        // Every source happens to have the refusal's length.
        let a = variant("HTTP/1.1 200 OK", &["Content-Length: 2"], Some("ab"), true);
        let b = gone(2);
        let delta = Delta::learn(&[(&a, &b), (&a, &b)]).unwrap();
        let other = variant("HTTP/1.1 200 OK", &["Content-Length: 3"], Some("abc"), true);
        assert!(delta.apply(&other, &b).is_err());
    }

    #[test]
    fn variables_read_as_what_they_generate() {
        let clock: VariableSpec = serde_yaml_ng::from_str("literal: same").unwrap();
        let mut a = IndexMap::new();
        a.insert("v1".to_owned(), clock.clone());
        let mut b = IndexMap::new();
        b.insert("v7".to_owned(), clock);
        let t = |s: &str| TemplateSource::Text(s.to_owned());
        assert_eq!(
            canon(&t("Date: ${v1} $${x}"), &a, 0),
            canon(&t("Date: ${v7} $${x}"), &b, 0)
        );
        assert_ne!(canon(&t("${v1 | html}"), &a, 0), canon(&t("${v1}"), &a, 0));
    }

    #[test]
    fn the_axes_name_what_differs() {
        let a: Form = (b"GET".to_vec(), form(Some("close")));
        let b: Form = (b"HEAD".to_vec(), form(Some("keep-alive")));
        assert_eq!(axes(&a, &b), "method HEAD+connection");
        assert_eq!(distance(&a, &b), 2);
        assert_eq!(distance(&a, &a), 0);
    }

    #[test]
    fn a_path_is_rewritten_where_the_template_and_the_bytes_agree() {
        let rx = b"<a href=\"http://h/docs/\">/docs/</a>";
        let literal = |rx: std::ops::Range<usize>| Span {
            rx,
            kind: SpanKind::Literal { at: "body".into() },
        };
        let field = Span {
            rx: 16..17,
            kind: SpanKind::Field {
                field: "host".into(),
                class: "host".into(),
                expr: "req.host".into(),
            },
        };
        let spans = [literal(0..16), field, literal(17..rx.len())];
        let text = "<a href=\"http://${req.host}/docs/\">/docs/</a>";
        let (out, spans, found) = rewrite_path(text, &spans, rx, "/docs/", "d").unwrap();
        assert_eq!(out, "<a href=\"http://${req.host}${d}/\">${d}/</a>");
        assert_eq!(found, 2);
        // The literal pieces around the value still cover the bytes without a gap.
        assert!(spans.windows(2).all(|w| w[0].rx.end == w[1].rx.start));
        assert_eq!(spans.first().map(|s| s.rx.start), Some(0));
        assert_eq!(spans.last().map(|s| s.rx.end), Some(rx.len()));
        // A template that shows the path more often than the bytes is refused.
        assert!(rewrite_path("/docs/ /docs/ /docs/", &spans, rx, "/docs/", "d").is_none());
    }

    #[test]
    fn a_path_is_cut_out_of_a_blob_and_inserted_again() {
        let bytes = b"see /docs/ and /docs/ here".to_vec();
        let blob = BlobOut {
            sha256: sha256_hex(&bytes),
            spans: vec![(0, 100..100 + bytes.len())],
            bytes: bytes.clone(),
        };
        let other = SpliceSpec {
            at: 4,
            len: 0,
            value: TemplateSource::Text("x".into()),
        };
        let (out, splices, cut) =
            cut_path(&blob, std::slice::from_ref(&other), "/docs/", "d").unwrap();
        assert_eq!(cut, 2);
        assert_eq!(out.bytes, b"see / and / here");
        assert_eq!(out.sha256, sha256_hex(&out.bytes));
        // The other insertion stays before the path that follows it.
        let places: Vec<(usize, usize)> = splices.iter().map(|s| (s.at, s.len)).collect();
        assert_eq!(places, vec![(4, 0), (4, 0), (10, 0)]);
        assert_eq!(splices[0], other);
        // Every byte left is still the captured one.
        for (off, rx) in &out.spans {
            assert_eq!(
                &out.bytes[*off..*off + rx.len()],
                &bytes[rx.start - 100..rx.end - 100]
            );
        }
        assert_eq!(
            out.spans.iter().map(|(_, r)| r.len()).sum::<usize>(),
            out.bytes.len()
        );
        // A path that an insertion splits is not cut.
        let inside = SpliceSpec {
            at: 6,
            len: 0,
            value: TemplateSource::Text("x".into()),
        };
        let (out, _, cut) = cut_path(&blob, &[inside], "/docs/", "d").unwrap();
        assert_eq!(
            (cut, out.bytes.as_slice()),
            (1, &b"see /docs/ and / here"[..])
        );
    }

    #[test]
    fn a_directory_rule_only_writes_plain_paths() {
        assert!(plain_path(b"/downloads/archive"));
        for bad in [&b"downloads"[..], b"/a/", b"/a$b", b"/a b", b"/a\r\n"] {
            assert!(!plain_path(bad), "{bad:?}");
        }
    }
}
