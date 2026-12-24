//! Provenance sidecar (`.lab/provenance.json`, schema `rsh-lab/provenance@2`): where every
//! byte of every compiled response comes from. The runtime ignores it (hidden directory).
//!
//! On disk a run is named once (`runs`), offsets follow from lengths and neighbouring spans of
//! one origin are one span ([`Provenance`] is the same either way).

use std::collections::BTreeMap;
use std::ops::Range;

use rsh_profile::TemplateSource;
use rsh_profile::spec::{BodySpec, FramingSpec, HeaderSpec, ResponseSpec, RouteSpec};
use serde::{Deserialize, Serialize};

use crate::util::escape_bytes;

/// Schema identifier.
pub const PROVENANCE_SCHEMA: &str = "rsh-lab/provenance@2";

/// A run of a capture.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRef {
    /// Source index (one per corpus) in `sources.json`.
    pub source: usize,
    pub capture: String,
    /// `<capture_id>/<seq>`.
    pub run: String,
}

/// What produces a span of a compiled response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum SpanKind {
    /// Literal bytes copied from the capture into the bundle (`at` names where).
    Literal { at: String },
    /// A generated field (`expr` is the template expression).
    Field {
        field: String,
        class: String,
        expr: String,
    },
    /// Produced by the runtime from the compiled structure (line endings of the head, chunk
    /// framing) and equal to these capture bytes in the exemplar.
    Computed { what: String },
}

/// A span of the exemplar response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireSpan {
    /// Offset in the compiled response as rendered for the exemplar.
    pub off: usize,
    pub len: usize,
    /// Bytes of the run's rx stream.
    pub rx: [usize; 2],
    #[serde(flatten)]
    pub kind: SpanKind,
    /// The run `rx` refers to when it is not the route's exemplar. Only a derived route has
    /// spans of several runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<RunRef>,
}

/// Why a route answers a request form nobody captured (`tier: derived`): the change between
/// two forms that held for every captured pair, and the pairs that show it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Derivation {
    /// What changes, in words: the class of resource and the two forms.
    pub rule: String,
    /// The captured pairs that show it: (request in the source form, request in the derived
    /// form), each `<set>/<probe>#<exchange>`.
    pub pairs: Vec<[String; 2]>,
}

/// Provenance of one route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteProvenance {
    pub route: String,
    /// `exact`, `parametric`, `class`.
    pub tier: String,
    /// Probes the route answers in the corpus (`<set>/<probe>#<exchange>`).
    pub members: Vec<String>,
    /// Run whose response the spans describe.
    pub exemplar: RunRef,
    /// Spans in order; they cover the exemplar response without gap.
    pub wire: Vec<WireSpan>,
    /// Generators of the route: variable → field and class.
    #[serde(default)]
    pub generators: BTreeMap<String, String>,
    /// Set for a route the compiler derived rather than copied from a captured answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived: Option<Derivation>,
}

/// A span of a blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobSpan {
    pub off: usize,
    pub len: usize,
    pub run: RunRef,
    pub rx: [usize; 2],
}

/// Provenance of one blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobProvenance {
    pub sha256: String,
    pub len: usize,
    pub spans: Vec<BlobSpan>,
}

/// The sidecar document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Provenance {
    pub schema: String,
    /// SHA-256 of `manifest.yaml`.
    pub bundle_digest: String,
    pub routes: Vec<RouteProvenance>,
    pub blobs: Vec<BlobProvenance>,
}

/// The document as written.
#[derive(Serialize, Deserialize)]
struct Document {
    schema: String,
    bundle_digest: String,
    /// Every run a route or a blob names, once.
    runs: Vec<RunRef>,
    /// Names the wire spans share: places of literal bytes, computed structures, classes and
    /// expressions of generated fields.
    names: Vec<String>,
    routes: Vec<WrittenRoute>,
    blobs: Vec<WrittenBlob>,
}

#[derive(Serialize, Deserialize)]
struct WrittenRoute {
    route: String,
    tier: String,
    members: Vec<String>,
    /// Position in `runs`.
    exemplar: usize,
    /// Byte of the exemplar's rx stream the first span starts at.
    rx: usize,
    /// In order: the bytes of a span follow those of the one before, in the response and in
    /// the capture.
    wire: Vec<WrittenSpan>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    generators: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    derived: Option<Derivation>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum WrittenSpan {
    /// `[len, field, class, expr]`: a generated field.
    Field(usize, String, usize, usize),
    /// `["l", len, at]`: literal bytes; `["c", len, what]`: computed by the runtime;
    /// `["j", run, rx]`: the next spans are bytes of `runs[run]` from `rx` (derived routes).
    Bytes(char, usize, usize),
}

#[derive(Serialize, Deserialize)]
struct WrittenBlob {
    sha256: String,
    len: usize,
    /// `[off, len, run, rx]`: `len` bytes of the blob at `off` are those of the rx stream of
    /// `runs[run]` from `rx`.
    spans: Vec<[usize; 4]>,
}

/// The position of `item` in `table`, added when missing.
fn placed<T: Ord + Clone>(table: &mut Vec<T>, at: &mut BTreeMap<T, usize>, item: &T) -> usize {
    *at.entry(item.clone()).or_insert_with(|| {
        table.push(item.clone());
        table.len().saturating_sub(1)
    })
}

impl Document {
    /// `Err` when `p` cannot be written without losing something: spans that do not follow one
    /// another, or a span whose length is not that of its capture bytes.
    fn of(p: &Provenance) -> Result<Document, String> {
        let mut runs = Vec::new();
        let mut run_at: BTreeMap<(usize, String, String), usize> = BTreeMap::new();
        let mut run = |r: &RunRef| {
            *run_at
                .entry((r.source, r.capture.clone(), r.run.clone()))
                .or_insert_with(|| {
                    runs.push(r.clone());
                    runs.len().saturating_sub(1)
                })
        };
        let mut names = Vec::new();
        let mut name_at = BTreeMap::new();
        let mut routes = Vec::new();
        for r in &p.routes {
            let start = r
                .wire
                .first()
                .filter(|s| s.from.is_none())
                .map_or(0, |s| s.rx[0]);
            let mut off = 0usize;
            let mut wire: Vec<WrittenSpan> = Vec::new();
            // The run and byte the next span starts at.
            let mut at = (r.exemplar.clone(), start);
            for s in &r.wire {
                let here = (s.from.as_ref().unwrap_or(&r.exemplar).clone(), s.rx[0]);
                if s.off != off
                    || s.rx[1] != s.rx[0].saturating_add(s.len)
                    || (r.derived.is_none() && here != at)
                {
                    return Err(format!(
                        "route {}: the span at {} does not follow the one before",
                        r.route, s.off
                    ));
                }
                if here != at {
                    let from = run(&here.0);
                    wire.push(WrittenSpan::Bytes('j', from, here.1));
                    at = here;
                }
                at.1 = s.rx[1];
                off = off.saturating_add(s.len);
                let (tag, name) = match &s.kind {
                    SpanKind::Literal { at } => ('l', at),
                    SpanKind::Computed { what } => ('c', what),
                    SpanKind::Field { field, class, expr } => {
                        let class = placed(&mut names, &mut name_at, class);
                        let expr = placed(&mut names, &mut name_at, expr);
                        wire.push(WrittenSpan::Field(s.len, field.clone(), class, expr));
                        continue;
                    }
                };
                let name = placed(&mut names, &mut name_at, name);
                match wire.last_mut() {
                    Some(WrittenSpan::Bytes(t, len, n)) if *t == tag && *n == name => {
                        *len = len.saturating_add(s.len);
                    }
                    _ => wire.push(WrittenSpan::Bytes(tag, s.len, name)),
                }
            }
            routes.push(WrittenRoute {
                route: r.route.clone(),
                tier: r.tier.clone(),
                members: r.members.clone(),
                exemplar: run(&r.exemplar),
                rx: start,
                wire,
                generators: r.generators.clone(),
                derived: r.derived.clone(),
            });
        }
        let mut blobs = Vec::new();
        for b in &p.blobs {
            let mut spans: Vec<[usize; 4]> = Vec::new();
            for s in &b.spans {
                if s.rx[1] != s.rx[0].saturating_add(s.len) {
                    return Err(format!(
                        "blob {}: the span at {} is not as long as its capture bytes",
                        b.sha256, s.off
                    ));
                }
                let from = run(&s.run);
                match spans.last_mut() {
                    Some([off, len, r, rx])
                        if *r == from
                            && off.saturating_add(*len) == s.off
                            && rx.saturating_add(*len) == s.rx[0] =>
                    {
                        *len = len.saturating_add(s.len);
                    }
                    _ => spans.push([s.off, s.len, from, s.rx[0]]),
                }
            }
            blobs.push(WrittenBlob {
                sha256: b.sha256.clone(),
                len: b.len,
                spans,
            });
        }
        Ok(Document {
            schema: p.schema.clone(),
            bundle_digest: p.bundle_digest.clone(),
            runs,
            names,
            routes,
            blobs,
        })
    }

    /// `Err` for another schema or a name or run the tables do not hold.
    fn read(self) -> Result<Provenance, String> {
        if self.schema != PROVENANCE_SCHEMA {
            return Err(format!(
                "provenance schema {} (this reader takes {PROVENANCE_SCHEMA}): compile the \
                 bundle again",
                self.schema
            ));
        }
        let run = |i: usize| {
            self.runs
                .get(i)
                .cloned()
                .ok_or_else(|| format!("no run {i} in the table"))
        };
        let name = |i: usize| {
            self.names
                .get(i)
                .cloned()
                .ok_or_else(|| format!("no name {i} in the table"))
        };
        let end = |a: usize, len: usize| {
            a.checked_add(len)
                .ok_or_else(|| "a span ends beyond any offset".to_owned())
        };
        let mut routes = Vec::new();
        for r in self.routes {
            let mut off = 0usize;
            let mut wire = Vec::new();
            let exemplar = run(r.exemplar)?;
            let mut at = (exemplar.clone(), r.rx);
            for w in r.wire {
                let (len, kind) = match w {
                    WrittenSpan::Bytes('j', from, rx) => {
                        at = (run(from)?, rx);
                        continue;
                    }
                    WrittenSpan::Field(len, field, class, expr) => (
                        len,
                        SpanKind::Field {
                            field,
                            class: name(class)?,
                            expr: name(expr)?,
                        },
                    ),
                    WrittenSpan::Bytes('l', len, at) => (len, SpanKind::Literal { at: name(at)? }),
                    WrittenSpan::Bytes('c', len, what) => {
                        (len, SpanKind::Computed { what: name(what)? })
                    }
                    WrittenSpan::Bytes(tag, ..) => return Err(format!("unknown span {tag:?}")),
                };
                let next = end(at.1, len)?;
                wire.push(WireSpan {
                    off,
                    len,
                    rx: [at.1, next],
                    kind,
                    from: (at.0 != exemplar).then(|| at.0.clone()),
                });
                at.1 = next;
                off = end(off, len)?;
            }
            routes.push(RouteProvenance {
                route: r.route,
                tier: r.tier,
                members: r.members,
                exemplar,
                wire,
                generators: r.generators,
                derived: r.derived,
            });
        }
        let mut blobs = Vec::new();
        for b in self.blobs {
            let mut spans = Vec::new();
            for [off, len, from, rx] in b.spans {
                spans.push(BlobSpan {
                    off,
                    len,
                    run: run(from)?,
                    rx: [rx, end(rx, len)?],
                });
            }
            blobs.push(BlobProvenance {
                sha256: b.sha256,
                len: b.len,
                spans,
            });
        }
        Ok(Provenance {
            schema: self.schema,
            bundle_digest: self.bundle_digest,
            routes,
            blobs,
        })
    }
}

impl Serialize for Provenance {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Document::of(self)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Provenance {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Document::deserialize(deserializer)?
            .read()
            .map_err(serde::de::Error::custom)
    }
}

/// Literal content of a template (expressions removed, `$$` unescaped), with the number of
/// expressions it holds.
pub fn literal_content(t: &TemplateSource) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut n = 0usize;
    lit_into(t, &mut out, &mut n);
    (out, n)
}

fn lit_into(t: &TemplateSource, out: &mut Vec<u8>, n: &mut usize) {
    match t {
        TemplateSource::Bytes(b) => out.extend_from_slice(b),
        TemplateSource::Parts(ps) => {
            for p in ps {
                lit_into(p, out, n);
            }
        }
        TemplateSource::Text(s) => {
            let b = s.as_bytes();
            let mut i = 0usize;
            while i < b.len() {
                match (b.get(i), b.get(i + 1)) {
                    (Some(b'$'), Some(b'$')) => {
                        out.push(b'$');
                        i += 2;
                    }
                    (Some(b'$'), Some(b'{')) => {
                        *n += 1;
                        let close = b
                            .get(i..)
                            .and_then(|r| r.iter().position(|&c| c == b'}'))
                            .map_or(b.len(), |p| i + p + 1);
                        i = close;
                    }
                    (Some(&c), _) => {
                        out.push(c);
                        i += 1;
                    }
                    (None, _) => break,
                }
            }
        }
    }
}

/// Literal content of a body spec, given the blobs of the bundle.
fn body_literal(
    b: &BodySpec,
    blobs: &BTreeMap<String, Vec<u8>>,
) -> Result<(Vec<u8>, usize), String> {
    if let Some(sha) = &b.blob {
        let data = blobs
            .get(sha)
            .ok_or_else(|| format!("blob {sha} is missing"))?;
        let mut n = 0usize;
        let out = data.clone();
        for s in &b.splices {
            if s.len != 0 {
                return Err("a splice replaces blob bytes; compiled splices only insert".into());
            }
            n += literal_content(&s.value).1;
            let (lit, _) = literal_content(&s.value);
            if !lit.is_empty() {
                return Err("a splice carries literal bytes".into());
            }
        }
        if b.interpolate {
            return Err("interpolated blobs are not produced by the compiler".into());
        }
        Ok((out, n))
    } else if let Some(t) = &b.text {
        Ok(literal_content(t))
    } else if let Some(l) = &b.literal {
        Ok((l.0.clone(), 0))
    } else {
        Err("body without a compiled source".into())
    }
}

/// Literal content of a route's response in wire order (head line endings and chunk framing
/// excluded: they are `Computed`) and its number of expressions.
pub fn route_literal(
    r: &RouteSpec,
    blobs: &BTreeMap<String, Vec<u8>>,
) -> Result<(Vec<u8>, usize), String> {
    let resp: &ResponseSpec = &r.response;
    let mut out = Vec::new();
    let mut n = 0usize;
    if let Some(raw) = &resp.raw {
        let (l, k) = body_literal(raw, blobs)?;
        return Ok((l, k));
    }
    if let Some(s) = &resp.status {
        let (l, k) = literal_content(s);
        out.extend(l);
        n += k;
    }
    for h in &resp.headers {
        match h {
            HeaderSpec::Raw(t) => {
                let (l, k) = literal_content(t);
                out.extend(l);
                n += k;
            }
            HeaderSpec::Pair {
                name,
                value,
                separator,
            } => {
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(
                    separator
                        .as_ref()
                        .map_or(b": ".as_slice(), |s| s.as_bytes()),
                );
                let (l, k) = literal_content(value);
                out.extend(l);
                n += k;
            }
        }
    }
    if let Some(b) = &resp.body {
        let (l, k) = body_literal(b, blobs)?;
        out.extend(l);
        n += k;
    }
    if let FramingSpec::Chunked(c) = &resp.framing {
        for t in &c.trailers {
            if let HeaderSpec::Raw(t) = t {
                let (l, k) = literal_content(t);
                out.extend(l);
                n += k;
            }
        }
    }
    Ok((out, n))
}

/// Checks that provenance covers every response byte of the bundle: wire spans are contiguous,
/// literal spans equal the route's literal content, every field span is an expression of the
/// route, every blob byte is covered by capture bytes equal to it. `rx` returns the rx stream of
/// a run.
pub fn verify(
    prov: &Provenance,
    routes: &[RouteSpec],
    blobs: &BTreeMap<String, Vec<u8>>,
    rx: &dyn Fn(&RunRef) -> Option<Vec<u8>>,
) -> Result<(), Vec<String>> {
    let mut errs = Vec::new();
    for r in routes {
        let Some(p) = prov.routes.iter().find(|p| p.route == r.id) else {
            errs.push(format!("route {} has no provenance", r.id));
            continue;
        };
        let Some(data) = rx(&p.exemplar) else {
            errs.push(format!(
                "route {}: exemplar run {} is not available",
                r.id, p.exemplar.run
            ));
            continue;
        };
        let mut off = 0usize;
        let mut prev_rx: Option<usize> = None;
        let mut lit = Vec::new();
        let mut fields = 0usize;
        // A derived route copies pieces of several captured answers: each span names its run.
        let mut others: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
        for s in &p.wire {
            if s.off != off {
                errs.push(format!("route {}: gap or overlap at offset {off}", r.id));
            }
            let rxr: Range<usize> = s.rx[0]..s.rx[1];
            let discontinuous = p.derived.is_none()
                && (s.from.is_some() || prev_rx.is_some_and(|e| e != rxr.start));
            if rxr.len() != s.len || discontinuous {
                errs.push(format!(
                    "route {}: span at {} is not contiguous in the capture",
                    r.id, s.off
                ));
            }
            prev_rx = Some(rxr.end);
            off = off.saturating_add(s.len);
            let source = match &s.from {
                None => Some(&data),
                Some(other) => others
                    .entry(other.run.clone())
                    .or_insert_with(|| rx(other))
                    .as_ref(),
            };
            match &s.kind {
                SpanKind::Literal { .. } => match source.and_then(|d| d.get(rxr)) {
                    Some(b) => lit.extend_from_slice(b),
                    None => errs.push(format!(
                        "route {}: span at {} outside the capture",
                        r.id, s.off
                    )),
                },
                SpanKind::Field { .. } => fields += 1,
                SpanKind::Computed { .. } => {}
            }
        }
        match route_literal(r, blobs) {
            Ok((l, n)) => {
                if l != lit {
                    let at = l
                        .iter()
                        .zip(&lit)
                        .position(|(a, b)| a != b)
                        .unwrap_or(l.len().min(lit.len()));
                    errs.push(format!(
                        "route {}: literal bytes differ from the capture at literal byte {at}: bundle {:?}, capture {:?}",
                        r.id,
                        escape_bytes(l.get(at..).unwrap_or(&[]), 40),
                        escape_bytes(lit.get(at..).unwrap_or(&[]), 40)
                    ));
                }
                if n < fields {
                    errs.push(format!(
                        "route {}: {fields} generated spans but {n} template expressions",
                        r.id
                    ));
                }
            }
            Err(e) => errs.push(format!("route {}: {e}", r.id)),
        }
    }
    for (sha, data) in blobs {
        let Some(bp) = prov.blobs.iter().find(|b| &b.sha256 == sha) else {
            errs.push(format!("blob {sha} has no provenance"));
            continue;
        };
        let mut covered = vec![false; data.len()];
        for s in &bp.spans {
            let Some(src) = rx(&s.run) else {
                errs.push(format!("blob {sha}: run {} is not available", s.run.run));
                continue;
            };
            let from = src.get(s.rx[0]..s.rx[1]);
            let to = data.get(s.off..s.off.saturating_add(s.len));
            match (from, to) {
                (Some(a), Some(b)) if a == b => {
                    for c in covered.iter_mut().skip(s.off).take(s.len) {
                        *c = true;
                    }
                }
                _ => errs.push(format!(
                    "blob {sha}: bytes {}..{} do not equal capture bytes",
                    s.off,
                    s.off.saturating_add(s.len)
                )),
            }
        }
        if let Some(i) = covered.iter().position(|c| !c) {
            errs.push(format!(
                "blob {sha}: byte {i} is not covered by capture bytes"
            ));
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Explains byte `offset` of route `route`.
pub fn explain(
    prov: &Provenance,
    route: &str,
    offset: usize,
    rx: Option<&[u8]>,
) -> Result<String, String> {
    let p = prov
        .routes
        .iter()
        .find(|p| p.route == route)
        .ok_or_else(|| format!("no route {route} in the provenance"))?;
    let total: usize = p.wire.iter().map(|s| s.len).sum();
    let s = p
        .wire
        .iter()
        .find(|s| offset >= s.off && offset < s.off.saturating_add(s.len))
        .ok_or_else(|| format!("offset {offset} is outside the response ({total} bytes)"))?;
    let k = offset - s.off;
    let at_rx = s.rx[0] + k;
    let byte = rx
        .filter(|_| s.from.is_none())
        .and_then(|d| d.get(at_rx).copied());
    let shown = byte.map_or_else(String::new, |b| {
        format!(" = 0x{b:02x} {:?}", escape_bytes(&[b], 8))
    });
    let run = s.from.as_ref().unwrap_or(&p.exemplar);
    let origin = format!(
        "capture {} run {} rx byte {at_rx} (span rx {}..{}, +{k})",
        run.capture, run.run, s.rx[0], s.rx[1]
    );
    Ok(match &s.kind {
        SpanKind::Literal { at } => {
            format!("route {route} byte {offset}{shown}: literal in {at}, copied from {origin}")
        }
        SpanKind::Field { field, class, expr } => format!(
            "route {route} byte {offset}{shown}: generated by ${{{expr}}} for field {field} ({class}); exemplar value from {origin}"
        ),
        SpanKind::Computed { what } => format!(
            "route {route} byte {offset}{shown}: {what}, computed by the runtime; equal to {origin}"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(seq: u32) -> RunRef {
        RunRef {
            source: 0,
            capture: "made-up".into(),
            run: format!("made-up/{seq}"),
        }
    }

    fn span(off: usize, len: usize, kind: SpanKind) -> WireSpan {
        WireSpan {
            off,
            len,
            rx: [10 + off, 10 + off + len],
            kind,
            from: None,
        }
    }

    fn made_up() -> Provenance {
        let body = || SpanKind::Literal { at: "body".into() };
        let blob = |off, len, seq, rx: usize| BlobSpan {
            off,
            len,
            run: run(seq),
            rx: [rx, rx + len],
        };
        Provenance {
            schema: PROVENANCE_SCHEMA.into(),
            bundle_digest: "d".into(),
            routes: vec![RouteProvenance {
                route: "r".into(),
                tier: "exact".into(),
                members: vec!["set/probe#0".into()],
                exemplar: run(1),
                wire: vec![
                    span(0, 4, body()),
                    span(4, 3, body()),
                    span(
                        7,
                        2,
                        SpanKind::Field {
                            field: "f".into(),
                            class: "clock".into(),
                            expr: "v1".into(),
                        },
                    ),
                    span(
                        9,
                        2,
                        SpanKind::Computed {
                            what: "line ending".into(),
                        },
                    ),
                ],
                generators: BTreeMap::new(),
                derived: None,
            }],
            blobs: vec![BlobProvenance {
                sha256: "s".into(),
                len: 9,
                spans: vec![blob(0, 4, 1, 100), blob(4, 2, 1, 104), blob(6, 3, 2, 7)],
            }],
        }
    }

    #[test]
    fn what_is_read_back_covers_the_same_bytes() {
        let written = serde_json::to_string(&made_up()).unwrap();
        // Each run once, whatever names it.
        assert_eq!(written.matches("made-up/1").count(), 1, "{written}");
        let back: Provenance = serde_json::from_str(&written).unwrap();
        // Neighbours of one origin are one span; everything else is as it was.
        let mut expected = made_up();
        let route = &mut expected.routes[0];
        route.wire.remove(1);
        route.wire[0] = span(0, 7, SpanKind::Literal { at: "body".into() });
        let spans = &mut expected.blobs[0].spans;
        spans.remove(1);
        spans[0].len = 6;
        spans[0].rx = [100, 106];
        assert_eq!(back, expected);
        // Writing it again changes nothing.
        assert_eq!(serde_json::to_string(&back).unwrap(), written);
    }

    #[test]
    fn a_derived_route_keeps_the_run_of_every_span() {
        let mut p = made_up();
        let route = &mut p.routes[0];
        route.derived = Some(Derivation {
            rule: "made up".into(),
            pairs: vec![["a#0".into(), "b#0".into()]],
        });
        // The second span of another run, the third back in the exemplar, out of order.
        route.wire[1].from = Some(run(2));
        route.wire[1].rx = [3, 6];
        route.wire[2].rx = [10, 12];
        let written = serde_json::to_string(&p).unwrap();
        let back: Provenance = serde_json::from_str(&written).unwrap();
        assert_eq!(back.routes, p.routes);
        assert_eq!(serde_json::to_string(&back).unwrap(), written);
        // The same spans in a route that is not derived are refused.
        p.routes[0].derived = None;
        assert!(serde_json::to_string(&p).is_err());
    }

    #[test]
    fn what_cannot_be_written_without_loss_is_refused() {
        let mut apart = made_up();
        apart.routes[0].wire[1].rx = [90, 93];
        assert!(serde_json::to_string(&apart).is_err());
        let mut short = made_up();
        short.blobs[0].spans[0].rx = [100, 101];
        assert!(serde_json::to_string(&short).is_err());
        let older = r#"{"schema":"rsh-lab/provenance@1","bundle_digest":"d","runs":[],
            "names":[],"routes":[],"blobs":[]}"#;
        let refused = serde_json::from_str::<Provenance>(older)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("compile the bundle again"), "{refused}");
    }
}
