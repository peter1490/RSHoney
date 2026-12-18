//! Provenance sidecar (`.lab/provenance.json`, schema `rsh-lab/provenance@1`): where every
//! byte of every compiled response comes from. The runtime ignores it (hidden directory).

use std::collections::BTreeMap;
use std::ops::Range;

use rsh_profile::TemplateSource;
use rsh_profile::spec::{BodySpec, FramingSpec, HeaderSpec, ResponseSpec, RouteSpec};
use serde::{Deserialize, Serialize};

use crate::util::escape_bytes;

/// Schema identifier.
pub const PROVENANCE_SCHEMA: &str = "rsh-lab/provenance@1";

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
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub schema: String,
    /// SHA-256 of `manifest.yaml`.
    pub bundle_digest: String,
    pub routes: Vec<RouteProvenance>,
    pub blobs: Vec<BlobProvenance>,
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
        for s in &p.wire {
            if s.off != off {
                errs.push(format!("route {}: gap or overlap at offset {off}", r.id));
            }
            let rxr: Range<usize> = s.rx[0]..s.rx[1];
            if rxr.len() != s.len || prev_rx.is_some_and(|e| e != rxr.start) {
                errs.push(format!(
                    "route {}: span at {} is not contiguous in the capture",
                    r.id, s.off
                ));
            }
            prev_rx = Some(rxr.end);
            off = off.saturating_add(s.len);
            match &s.kind {
                SpanKind::Literal { .. } => match data.get(rxr) {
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
    let byte = rx.and_then(|d| d.get(at_rx).copied());
    let shown = byte.map_or_else(String::new, |b| {
        format!(" = 0x{b:02x} {:?}", escape_bytes(&[b], 8))
    });
    let origin = format!(
        "capture {} run {} rx byte {at_rx} (span rx {}..{}, +{k})",
        p.exemplar.capture, p.exemplar.run, s.rx[0], s.rx[1]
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
