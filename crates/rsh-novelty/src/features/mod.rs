//! Feature extractors.
//!
//! Each extractor is independent: it reads a [`Prepared`] observation (fields located and
//! decoded once, under the descriptor's caps) and the compiled markers, and returns at most one
//! [`FeatureResult`] — a strength in `0..=1`, the labels of what it recognised, and evidence
//! spans into the raw request. Every extractor is linear in the scanned bytes.

pub mod binary;
pub mod encoding;
pub mod headers;
pub mod injection;
pub mod length;
pub mod protocol;
pub mod serial;
pub mod traversal;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::decode::{Layers, View, decode_layers, is_b64_byte, runs, strings_view};
use crate::descriptor::CompiledMarkers;
use crate::http::{BodyClass, HttpView};
use crate::span::{Evidence, Field, Span, lossy_name};

pub use length::{LengthBaselines, LengthMeasure, length_measures};

/// The exploit-like traits of docs/06 §5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureKind {
    /// Path traversal in any encoding.
    Traversal,
    /// Over-long fields and length outliers against the route baseline.
    Length,
    /// Serialised-object markers, plain or wrapped.
    Serialised,
    /// Shell, template, expression-language and other injection shapes.
    Injection,
    /// Unusual or layered encodings.
    Encoding,
    /// Binary data where text is expected.
    Binary,
    /// Header anomalies: duplicates, illegal characters, smuggling shapes, hop-by-hop abuse.
    HeaderAnomaly,
    /// Protocol-violation shapes in the raw bytes.
    ProtocolViolation,
}

impl FeatureKind {
    /// Every kind, in a fixed order.
    pub const ALL: [FeatureKind; 8] = [
        FeatureKind::Traversal,
        FeatureKind::Length,
        FeatureKind::Serialised,
        FeatureKind::Injection,
        FeatureKind::Encoding,
        FeatureKind::Binary,
        FeatureKind::HeaderAnomaly,
        FeatureKind::ProtocolViolation,
    ];

    /// Snake-case name.
    pub fn name(self) -> &'static str {
        match self {
            FeatureKind::Traversal => "traversal",
            FeatureKind::Length => "length",
            FeatureKind::Serialised => "serialised",
            FeatureKind::Injection => "injection",
            FeatureKind::Encoding => "encoding",
            FeatureKind::Binary => "binary",
            FeatureKind::HeaderAnomaly => "header_anomaly",
            FeatureKind::ProtocolViolation => "protocol_violation",
        }
    }

    /// Human label used in explanations.
    pub fn label(self) -> &'static str {
        match self {
            FeatureKind::Traversal => "path traversal",
            FeatureKind::Length => "over-long field",
            FeatureKind::Serialised => "serialised object",
            FeatureKind::Injection => "injection shape",
            FeatureKind::Encoding => "unusual encoding",
            FeatureKind::Binary => "binary data where text is expected",
            FeatureKind::HeaderAnomaly => "header anomaly",
            FeatureKind::ProtocolViolation => "protocol violation",
        }
    }
}

/// Output of one extractor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FeatureResult {
    /// Which extractor.
    pub kind: FeatureKind,
    /// Strength in `0..=1`.
    pub value: f64,
    /// Distinct labels of what was recognised (sorted, capped).
    pub labels: Vec<String>,
    /// Evidence spans (capped by the descriptor's `max_evidence`).
    pub evidence: Vec<Evidence>,
}

/// Accumulates one feature's value, labels and evidence.
pub(crate) struct Collector {
    kind: FeatureKind,
    value: f64,
    labels: BTreeSet<String>,
    evidence: Vec<Evidence>,
    max_evidence: usize,
}

const MAX_LABELS: usize = 16;

impl Collector {
    pub(crate) fn new(kind: FeatureKind, max_evidence: usize) -> Self {
        Self {
            kind,
            value: 0.0,
            labels: BTreeSet::new(),
            evidence: Vec::new(),
            max_evidence,
        }
    }

    /// Raises the value to at least `v` (clamped to 0..=1).
    pub(crate) fn raise(&mut self, v: f64) {
        let v = if v.is_finite() {
            v.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if v > self.value {
            self.value = v;
        }
    }

    pub(crate) fn label(&mut self, l: impl Into<String>) {
        if self.labels.len() < MAX_LABELS {
            self.labels.insert(l.into());
        }
    }

    pub(crate) fn evidence(&mut self, e: Evidence) {
        if self.evidence.len() < self.max_evidence
            && !self
                .evidence
                .iter()
                .any(|x| x.span == e.span && x.label == e.label)
        {
            self.evidence.push(e);
        }
    }

    pub(crate) fn finish(self) -> Option<FeatureResult> {
        (self.value > 0.0).then(|| FeatureResult {
            kind: self.kind,
            value: self.value,
            labels: self.labels.into_iter().collect(),
            evidence: self.evidence,
        })
    }
}

/// What a scanned field is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The request path.
    Path,
    /// A query parameter name.
    QueryKey,
    /// A query parameter value.
    QueryValue,
    /// A header value.
    HeaderValue,
    /// A body parameter name.
    BodyKey,
    /// A body parameter value.
    BodyParam,
    /// A whole body (not split into parameters).
    Body,
    /// Whole unit of a non-HTTP protocol.
    Raw,
}

/// One field located and decoded.
#[derive(Clone, Debug)]
pub struct FieldScan {
    /// Where the field is.
    pub field: Field,
    /// What kind of field it is.
    pub role: Role,
    /// Raw span of the whole field.
    pub span: Span,
    /// Raw span actually scanned (prefix of `span`, within the caps).
    pub scanned: Span,
    /// Text is expected here (binary content is an anomaly).
    pub text_expected: bool,
    /// Decoded layers (identity first).
    pub layers: Layers,
}

impl FieldScan {
    /// The most decoded view.
    pub fn last(&self) -> &View {
        self.layers.last().unwrap_or(&EMPTY_VIEW)
    }

    /// The raw view (layer 0).
    pub fn first(&self) -> &View {
        self.layers.layers.first().unwrap_or(&EMPTY_VIEW)
    }
}

static EMPTY_VIEW: View = View {
    bytes: Vec::new(),
    origin: Vec::new(),
};

/// An observation located and decoded once, shared by all extractors.
#[derive(Clone, Debug)]
pub struct Prepared<'a> {
    /// Raw request bytes.
    pub raw: &'a [u8],
    /// Parsed HTTP view, for HTTP.
    pub http: Option<&'a HttpView>,
    /// Protocol name.
    pub protocol: String,
    /// The protocol is a text protocol.
    pub text_protocol: bool,
    /// Body class, for HTTP.
    pub body_class: Option<BodyClass>,
    /// Fields located and decoded.
    pub fields: Vec<FieldScan>,
    /// Scan caps were reached: some bytes were not analysed.
    pub truncated: bool,
    /// Body codings undone before the body was scanned (chunked, gzip, deflate, br, zstd).
    pub body_codings: Vec<crate::body::BodyCoding>,
}

struct Budget {
    remaining: usize,
    fields: usize,
    truncated: bool,
}

/// Codings of parts listed on the observation.
const MAX_PART_CODINGS_LISTED: usize = 32;

/// Takes the parts of a multipart body apart into fields: each part's name, file names,
/// headers and content, its declared transfer encoding and content coding undone, and the
/// parts of a part that is multipart itself, within the descriptor's caps.
struct PartWalk<'a, F> {
    add_view: &'a F,
    body: &'a crate::descriptor::BodyMarkers,
    /// Parts that may still be split off, all levels together.
    parts_left: usize,
    /// Bytes that may still be produced by decoding parts' content codings, all stages
    /// together.
    decode_left: usize,
    codings: Vec<crate::body::BodyCoding>,
}

impl<F> PartWalk<'_, F>
where
    F: Fn(&mut Vec<FieldScan>, &mut Budget, Field, Role, View, usize, bool, bool),
{
    #[allow(clippy::too_many_arguments)]
    fn walk(
        &mut self,
        fields: &mut Vec<FieldScan>,
        b: &mut Budget,
        view: &View,
        field_end: usize,
        split: &crate::body::Multipart,
        prefix: &str,
        depth: usize,
    ) {
        let add_view = self.add_view;
        let piece = |r: &std::ops::Range<usize>| sub_view(view, r.start, r.end);
        // Where a piece ends in the raw request.
        let end = |r: &std::ops::Range<usize>| raw_end(view, r.end, field_end);
        for range in &split.outside {
            let rest = piece(range);
            if !rest.bytes.trim_ascii().is_empty() {
                add_view(
                    fields,
                    b,
                    Field::Body,
                    Role::Body,
                    rest,
                    end(range),
                    false,
                    false,
                );
            }
        }
        for part in &split.parts {
            if b.fields == 0 || b.remaining == 0 {
                b.truncated = true;
                break;
            }
            let name = part.name.as_ref().map(piece).unwrap_or_default();
            let name_end = part.name.as_ref().map_or(field_end, end);
            let own = lossy_name(&name.bytes, 64);
            let label = if prefix.is_empty() {
                own
            } else {
                lossy_name(format!("{prefix}.{own}").as_bytes(), 64)
            };
            for filename in &part.filenames {
                add_view(
                    fields,
                    b,
                    Field::BodyParam(format!("{label}.filename")),
                    Role::BodyParam,
                    piece(filename),
                    end(filename),
                    true,
                    false,
                );
            }
            if part.name.is_some() {
                add_view(
                    fields,
                    b,
                    Field::BodyKey(label.clone()),
                    Role::BodyKey,
                    name,
                    name_end,
                    true,
                    false,
                );
            }
            // The content, then what a decoder of its coding did not account for.
            let contents = self.content(b, view, part);
            let boundary = self
                .header(view, part, "content-type")
                .and_then(|v| crate::body::multipart_boundary(&v));
            for content in contents {
                if let Some(boundary) = &boundary {
                    if depth < self.body.max_multipart_depth && self.parts_left > 0 {
                        if let Some(inner) =
                            crate::body::split_multipart(&content.bytes, boundary, self.parts_left)
                        {
                            b.truncated |= inner.overflow;
                            self.parts_left = self.parts_left.saturating_sub(inner.parts.len());
                            self.walk(
                                fields,
                                b,
                                &content,
                                end(&part.content),
                                &inner,
                                &label,
                                depth.saturating_add(1),
                            );
                            continue;
                        }
                    } else {
                        b.truncated = true;
                    }
                }
                // A file is arbitrary content; anything else is a form value.
                let (role, text) = if part.filenames.is_empty() {
                    (Role::BodyParam, true)
                } else {
                    (Role::Body, false)
                };
                add_view(
                    fields,
                    b,
                    Field::BodyParam(label.clone()),
                    role,
                    content,
                    end(&part.content),
                    text,
                    false,
                );
            }
            // After the content, so that long headers do not use up the budget before it.
            for h in &part.headers {
                let header = lossy_name(&piece(&h.name).bytes, 64).to_ascii_lowercase();
                add_view(
                    fields,
                    b,
                    Field::HeaderValue(format!("part:{header}")),
                    Role::HeaderValue,
                    piece(&h.value),
                    end(&h.value),
                    true,
                    false,
                );
            }
        }
    }

    /// The value of the part's first header of this name.
    fn header(&self, view: &View, part: &crate::body::Part, name: &str) -> Option<Vec<u8>> {
        part.headers
            .iter()
            .find(|h| {
                sub_view(view, h.name.start, h.name.end)
                    .bytes
                    .trim_ascii()
                    .eq_ignore_ascii_case(name.as_bytes())
            })
            .map(|h| sub_view(view, h.value.start, h.value.end).bytes)
    }

    /// The part's content as it was before it was encoded for transfer, followed by what a
    /// decoder of its content coding did not account for, as sent.
    fn content(&mut self, b: &mut Budget, view: &View, part: &crate::body::Part) -> Vec<View> {
        let mut content = sub_view(view, part.content.start, part.content.end);
        if let Some(coding) = self.header(view, part, &self.body.part_encoding) {
            let coding = coding.to_ascii_lowercase();
            let is = |list: &[String]| list.iter().any(|c| c.as_bytes() == coding);
            if is(&self.body.part_base64) {
                content = crate::body::unbase64(&content).unwrap_or(content);
            } else if is(&self.body.part_quoted_printable) {
                content = crate::body::unquote_printable(&content);
            }
        }
        let mut unread = Vec::new();
        if let Some(value) = self.header(view, part, &self.body.content_encoding) {
            let chain = crate::body::coding_names(&value);
            // A part may always decode a little, also once the shared budget is spent: a
            // bomb in one part does not blind the next. All parts together stay within
            // twice `max_output`.
            let floor = self.body.max_output / self.body.max_parts.max(1);
            let allowance = self.decode_left.max(floor);
            let mut decoded = content.clone();
            let done = crate::body::undo_codings(
                &mut decoded,
                &chain,
                self.body,
                self.body.max_output,
                allowance,
            );
            b.truncated |= done.truncated;
            // Every stage is charged, not only the last one.
            self.decode_left = self.decode_left.saturating_sub(done.produced);
            if !done.codings.is_empty() {
                content = decoded;
                unread = done.unread;
                let room = MAX_PART_CODINGS_LISTED.saturating_sub(self.codings.len());
                self.codings.extend(done.codings.into_iter().take(room));
            }
        }
        let mut out = vec![content];
        out.append(&mut unread);
        out
    }
}

/// Locates and decodes the fields of an observation within the descriptor's caps.
pub fn prepare<'a>(
    raw: &'a [u8],
    http: Option<&'a HttpView>,
    protocol: &str,
    markers: &CompiledMarkers,
) -> Prepared<'a> {
    let lim = markers.limits();
    let text_protocol = http.is_some() || markers.is_text_protocol(protocol);
    let mut b = Budget {
        remaining: lim.max_total_scan,
        fields: lim.max_fields,
        truncated: false,
    };
    let mut fields = Vec::new();
    let mut body_class = None;
    if http.is_some_and(|v| v.cut) {
        b.truncated = true;
    }
    let add = |fields: &mut Vec<FieldScan>,
               b: &mut Budget,
               field: Field,
               role: Role,
               span: Span,
               text: bool,
               plus: bool| {
        if b.fields == 0 || b.remaining == 0 {
            b.truncated = true;
            return;
        }
        let take = span.len().min(lim.max_field_scan).min(b.remaining);
        if take < span.len() {
            b.truncated = true;
        }
        b.remaining -= take;
        b.fields -= 1;
        let scanned = Span::new(span.start, span.start.saturating_add(take));
        let layers = decode_layers(
            scanned.slice(raw),
            scanned.start,
            lim.max_decode_layers,
            plus,
        );
        fields.push(FieldScan {
            field,
            role,
            span,
            scanned,
            text_expected: text,
            layers,
        });
    };
    // A field taken from a decoded view (de-chunked or inflated body) rather than a raw span.
    let add_view = |fields: &mut Vec<FieldScan>,
                    b: &mut Budget,
                    field: Field,
                    role: Role,
                    view: View,
                    field_end: usize,
                    text: bool,
                    plus: bool| {
        if b.fields == 0 || b.remaining == 0 {
            b.truncated = true;
            return;
        }
        let take = view.len().min(lim.max_field_scan).min(b.remaining);
        if take < view.len() {
            b.truncated = true;
        }
        b.remaining -= take;
        b.fields -= 1;
        let span = view.raw_span(0, view.len(), field_end);
        let scanned = view.raw_span(0, take, field_end);
        let scanned_end = view
            .origin
            .get(take)
            .map_or(field_end, |&o| o as usize)
            .max(scanned.end);
        let prefix = sub_view(&view, 0, take);
        let layers = layers_over(&prefix, scanned_end, lim.max_decode_layers, plus);
        fields.push(FieldScan {
            field,
            role,
            span,
            scanned,
            text_expected: text,
            layers,
        });
    };
    let mut body_codings = Vec::new();
    match http {
        Some(v) => {
            add(
                &mut fields,
                &mut b,
                Field::Path,
                Role::Path,
                v.path,
                true,
                false,
            );
            for q in &v.query_pairs {
                let name = lossy_name(q.key.slice(raw), 64);
                add(
                    &mut fields,
                    &mut b,
                    Field::QueryKey(name.clone()),
                    Role::QueryKey,
                    q.key,
                    true,
                    true,
                );
                if let Some(val) = q.value {
                    add(
                        &mut fields,
                        &mut b,
                        Field::QueryValue(name),
                        Role::QueryValue,
                        val,
                        true,
                        true,
                    );
                }
            }
            for h in &v.headers {
                let name = v.header_name(raw, h);
                add(
                    &mut fields,
                    &mut b,
                    Field::HeaderValue(name),
                    Role::HeaderValue,
                    h.value,
                    true,
                    false,
                );
            }
            let desc = &markers.desc;
            let decoded = crate::body::decode_body(raw, v, &desc.body, &desc.headers);
            let class = match &decoded {
                Some(d) => {
                    if d.truncated {
                        b.truncated = true;
                    }
                    body_codings = d.codings.clone();
                    v.body_class_of(raw, &d.view.bytes)
                }
                None => v.body_class(raw),
            };
            // When all of it decoded to nothing, the class is that of what was left.
            let class = match &decoded {
                Some(d) if d.view.is_empty() => d
                    .unread
                    .first()
                    .map_or(class, |u| v.body_class_of(raw, &u.bytes)),
                _ => class,
            };
            body_class = Some(class);
            let mut parts = PartWalk {
                add_view: &add_view,
                body: &desc.body,
                parts_left: desc.body.max_parts,
                decode_left: desc.body.max_output,
                codings: Vec::new(),
            };
            // A multipart body that does not split falls through and is scanned whole.
            let split_of = |class: BodyClass, view: &View, parts_left: usize| {
                (class == BodyClass::Multipart && desc.body.split_multipart && parts_left > 0)
                    .then(|| v.header_value(raw, "content-type"))
                    .flatten()
                    .and_then(crate::body::multipart_boundary)
                    .and_then(|b| crate::body::split_multipart(&view.bytes, &b, parts_left))
            };
            if let Some(d) = decoded {
                // Scan the decoded body, then what the decoders did not account for, each
                // the same way; all bytes keep raw origins for evidence.
                let views = std::iter::once((class, d.view)).chain(
                    d.unread
                        .into_iter()
                        .map(|u| (v.body_class_of(raw, &u.bytes), u)),
                );
                for (class, view) in views {
                    if let Some(split) = split_of(class, &view, parts.parts_left) {
                        // Parts that were not taken apart are only scanned as raw bytes.
                        b.truncated |= split.overflow;
                        parts.parts_left = parts.parts_left.saturating_sub(split.parts.len());
                        parts.walk(&mut fields, &mut b, &view, d.field_end, &split, "", 1);
                        continue;
                    }
                    match class {
                        BodyClass::Empty => {}
                        BodyClass::Form => {
                            let pairs =
                                form_pairs_in(&view.bytes, lim.max_fields.saturating_add(1));
                            if pairs.len() > lim.max_fields {
                                b.truncated = true;
                            }
                            for ((ks, ke), val) in pairs {
                                let key = sub_view(&view, ks, ke);
                                let name = lossy_name(&key.bytes, 64);
                                add_view(
                                    &mut fields,
                                    &mut b,
                                    Field::BodyKey(name.clone()),
                                    Role::BodyKey,
                                    key,
                                    raw_end(&view, ke, d.field_end),
                                    true,
                                    true,
                                );
                                if let Some((vs, ve)) = val {
                                    add_view(
                                        &mut fields,
                                        &mut b,
                                        Field::BodyParam(name),
                                        Role::BodyParam,
                                        sub_view(&view, vs, ve),
                                        raw_end(&view, ve, d.field_end),
                                        true,
                                        true,
                                    );
                                }
                            }
                        }
                        c => add_view(
                            &mut fields,
                            &mut b,
                            Field::Body,
                            Role::Body,
                            view,
                            d.field_end,
                            c.expects_text(),
                            false,
                        ),
                    }
                }
            } else if let Some((view, split)) = {
                let take = v.body.len().min(lim.max_total_scan);
                let body = v.body.slice(raw);
                let view = View::identity(body.get(..take).unwrap_or(body), v.body.start);
                split_of(class, &view, parts.parts_left).map(|split| (view, split))
            } {
                // Parts that were not taken apart are only scanned as raw bytes.
                if split.overflow || view.len() < v.body.len() {
                    b.truncated = true;
                }
                parts.parts_left = parts.parts_left.saturating_sub(split.parts.len());
                parts.walk(&mut fields, &mut b, &view, v.body.end, &split, "", 1);
            } else {
                match class {
                    BodyClass::Empty => {}
                    BodyClass::Form => {
                        let pairs = form_pairs(raw, v.body, lim.max_fields.saturating_add(1));
                        if pairs.len() > lim.max_fields {
                            b.truncated = true;
                        }
                        for (k, val) in pairs {
                            let name = lossy_name(k.slice(raw), 64);
                            add(
                                &mut fields,
                                &mut b,
                                Field::BodyKey(name.clone()),
                                Role::BodyKey,
                                k,
                                true,
                                true,
                            );
                            if let Some(val) = val {
                                add(
                                    &mut fields,
                                    &mut b,
                                    Field::BodyParam(name),
                                    Role::BodyParam,
                                    val,
                                    true,
                                    true,
                                );
                            }
                        }
                    }
                    c => add(
                        &mut fields,
                        &mut b,
                        Field::Body,
                        Role::Body,
                        v.body,
                        c.expects_text(),
                        false,
                    ),
                }
            }
            body_codings.extend(parts.codings);
        }
        None => {
            let whole = Span::new(0, raw.len());
            if text_protocol {
                add(
                    &mut fields,
                    &mut b,
                    Field::Raw,
                    Role::Raw,
                    whole,
                    true,
                    false,
                );
            } else {
                // Binary protocol: scan the printable strings it carries.
                let take = raw.len().min(lim.max_field_scan).min(b.remaining);
                if take < raw.len() {
                    b.truncated = true;
                }
                let scanned = Span::new(0, take);
                let view = strings_view(scanned.slice(raw), 0, 4, take);
                let layers = Layers {
                    layers: vec![view],
                    stats: vec![Default::default()],
                    field_end: take,
                    hit_cap: false,
                };
                // Decode rounds on the strings view: reuse decode_layers on its bytes and remap.
                let decoded = remap_layers(&layers, lim.max_decode_layers);
                fields.push(FieldScan {
                    field: Field::Raw,
                    role: Role::Raw,
                    span: whole,
                    scanned,
                    text_expected: false,
                    layers: decoded,
                });
            }
        }
    }
    // More base64 or hex runs in a field than are unwrapped: the later ones are not looked into.
    let shortest = lim.min_b64_run.min(lim.min_hex_run);
    let too_many_runs = |view: &View| {
        let most = lim.max_blob_runs.saturating_add(1);
        runs(&view.bytes, shortest, most, is_b64_byte).len() > lim.max_blob_runs
    };
    if fields
        .iter()
        .any(|f| too_many_runs(f.first()) || too_many_runs(f.last()))
    {
        b.truncated = true;
    }
    Prepared {
        raw,
        http,
        protocol: protocol.to_ascii_lowercase(),
        text_protocol,
        body_class,
        fields,
        truncated: b.truncated,
        body_codings,
    }
}

/// The raw offset at which decoded position `at` of a view begins, or `field_end` past the
/// last byte.
fn raw_end(v: &View, at: usize, field_end: usize) -> usize {
    v.origin.get(at).map_or(field_end, |&o| o as usize)
}

/// Bytes `[s, e)` of a view with their origins.
fn sub_view(v: &View, s: usize, e: usize) -> View {
    let e = e.min(v.bytes.len()).min(v.origin.len());
    let s = s.min(e);
    View {
        bytes: v.bytes.get(s..e).map(<[u8]>::to_vec).unwrap_or_default(),
        origin: v.origin.get(s..e).map(<[u32]>::to_vec).unwrap_or_default(),
    }
}

/// Decoding rounds over a view whose bytes already carry raw origins (a decoded body):
/// every decoded byte maps back through the view to the raw request.
fn layers_over(base: &View, field_end: usize, max_layers: usize, plus: bool) -> Layers {
    let inner = decode_layers(&base.bytes, 0, max_layers, plus);
    let end = u32::try_from(field_end).unwrap_or(u32::MAX);
    let layers = inner
        .layers
        .iter()
        .map(|l| View {
            bytes: l.bytes.clone(),
            origin: l
                .origin
                .iter()
                .map(|&o| base.origin.get(o as usize).copied().unwrap_or(end))
                .collect(),
        })
        .collect();
    Layers {
        layers,
        stats: inner.stats,
        field_end,
        hit_cap: inner.hit_cap,
    }
}

/// A `(start, end)` index range into a byte slice.
type IndexRange = (usize, usize);

/// `key[=value]` pairs of form-encoded bytes, as index ranges into `bytes`.
fn form_pairs_in(bytes: &[u8], max: usize) -> Vec<(IndexRange, Option<IndexRange>)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for i in 0..=bytes.len() {
        if i == bytes.len() || bytes.get(i) == Some(&b'&') {
            if i > start {
                let pair = bytes.get(start..i).unwrap_or_default();
                match pair.iter().position(|&c| c == b'=') {
                    Some(eq) => out.push(((start, start + eq), Some((start + eq + 1, i)))),
                    None => out.push(((start, i), None)),
                }
                if out.len() >= max {
                    break;
                }
            }
            start = i + 1;
        }
    }
    out
}

/// Decodes a non-identity first view and maps the decoded origins back through it.
fn remap_layers(base: &Layers, max_layers: usize) -> Layers {
    let Some(first) = base.layers.first() else {
        return base.clone();
    };
    let inner = decode_layers(&first.bytes, 0, max_layers, false);
    let mut out = Layers {
        layers: Vec::with_capacity(inner.layers.len()),
        stats: inner.stats.clone(),
        field_end: base.field_end,
        hit_cap: inner.hit_cap,
    };
    for l in &inner.layers {
        let origin = l
            .origin
            .iter()
            .map(|&o| first.origin.get(o as usize).copied().unwrap_or(u32::MAX))
            .collect();
        out.layers.push(View {
            bytes: l.bytes.clone(),
            origin,
        });
    }
    out
}

/// `key[=value]` pairs of a form-encoded body.
pub fn form_pairs(raw: &[u8], body: Span, max: usize) -> Vec<(Span, Option<Span>)> {
    let bytes = body.slice(raw);
    let mut out = Vec::new();
    let mut start = 0usize;
    for i in 0..=bytes.len() {
        if i == bytes.len() || bytes.get(i) == Some(&b'&') {
            if i > start {
                let pair = Span::new(body.start + start, body.start + i);
                let pb = pair.slice(raw);
                match pb.iter().position(|&c| c == b'=') {
                    Some(eq) => out.push((
                        Span::new(pair.start, pair.start + eq),
                        Some(Span::new(pair.start + eq + 1, pair.end)),
                    )),
                    None => out.push((pair, None)),
                }
                if out.len() >= max {
                    break;
                }
            }
            start = i + 1;
        }
    }
    out
}

/// Runs every extractor.
pub fn extract_all(
    p: &Prepared<'_>,
    m: &CompiledMarkers,
    baselines: &LengthBaselines,
) -> Vec<FeatureResult> {
    let mut out = Vec::new();
    out.extend(traversal::extract(p, m));
    out.extend(length::extract(p, m, baselines));
    out.extend(serial::extract(p, m));
    out.extend(injection::extract(p, m));
    out.extend(encoding::extract(p, m));
    out.extend(binary::extract(p, m));
    out.extend(headers::extract(p, m));
    out.extend(protocol::extract(p, m));
    out
}

/// Feature values by kind (missing kinds are absent).
pub fn values_by_kind(results: &[FeatureResult]) -> BTreeMap<FeatureKind, f64> {
    results.iter().map(|r| (r.kind, r.value)).collect()
}
