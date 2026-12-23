//! Reverse index over public scanner templates (docs/06 §4.3, source 3).
//!
//! Templates in the widely used community YAML format are read leniently (it is a third-party
//! format; unknown keys are ignored). From each template the index extracts:
//!
//! * identifiers: `id`, `info.name`, `info.severity`, `info.reference`, `info.tags`,
//!   `info.classification.cve-id` / `cwe-id`, `info.metadata.vendor` / `product`;
//! * request shapes: for `http` (or legacy `requests`) blocks, the method and path of each
//!   `path` entry or `raw` request, with `{{…}}` placeholders turned into wildcards (inline
//!   `variables` substituted, inline `payloads` lists expanded), plus distinctive header and
//!   body markers; for `network` / `tcp` blocks, literal markers of each input's `data`.
//!
//! An observation matching a shape is labelled with the template's identifiers and stage
//! `check`. A shape whose path is too generic (fewer than `strong_path_literal` letters and
//! digits) only matches when at least one of its markers also matches; a generic shape
//! without markers is not indexed.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use memchr::memmem;
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;

use crate::combine::{Contribution, SourceKind};
use crate::field::origin_form;
use crate::library::{is_cve, normalize_vuln_id, valid_technique};
use crate::limits::Limits;
use crate::observation::Observation;
use crate::stage::Stage;
use crate::transform::url_decode;

/// Settings of the reverse index.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TemplateConfig {
    /// Confidence of a shape match.
    pub base_confidence: f64,
    /// Added when at least one header or body marker also matched.
    pub marker_bonus: f64,
    /// Ceiling for template matches.
    pub max_confidence: f64,
    /// Letters and digits a path needs to match without a marker.
    pub strong_path_literal: usize,
    /// Shortest body literal used as a marker.
    pub min_body_marker: usize,
    /// Shortest network payload literal used as a marker.
    pub min_payload_marker: usize,
    /// Header names never used as markers (compared case-insensitively).
    pub generic_headers: Vec<String>,
    /// ATT&CK techniques attached to every template match (empty by default; scanner checks
    /// are often labelled with the active-scanning technique by operators).
    pub techniques: Vec<String>,
}

impl Default for TemplateConfig {
    fn default() -> Self {
        Self {
            base_confidence: crate::defaults::TEMPLATE_BASE_CONFIDENCE,
            marker_bonus: crate::defaults::TEMPLATE_MARKER_BONUS,
            max_confidence: crate::defaults::TEMPLATE_MAX_CONFIDENCE,
            strong_path_literal: 8,
            min_body_marker: 8,
            min_payload_marker: 6,
            generic_headers: [
                "host",
                "user-agent",
                "accept",
                "accept-language",
                "accept-encoding",
                "accept-charset",
                "connection",
                "content-length",
                "content-type",
                "cookie",
                "origin",
                "referer",
                "upgrade-insecure-requests",
                "cache-control",
                "pragma",
                "te",
                "dnt",
                "x-requested-with",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
            techniques: Vec::new(),
        }
    }
}

/// What the index knows about one template.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TemplateInfo {
    /// Template identifier.
    pub id: String,
    /// `info.name`.
    pub name: Option<String>,
    /// `info.severity`.
    pub severity: Option<String>,
    /// CVE identifiers.
    pub vulns: Vec<String>,
    /// CWE identifiers.
    pub cwe: Vec<String>,
    /// `info.metadata.product` (with vendor when present).
    pub product: Option<String>,
    /// `info.reference`.
    pub references: Vec<String>,
    /// `info.tags`.
    pub tags: Vec<String>,
    /// File the template came from.
    pub origin: String,
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Lit(Vec<u8>),
    Wild,
}

#[derive(Clone, Debug)]
struct HttpShape {
    template: u32,
    method: String,
    raw: Vec<Tok>,
    decoded: Vec<Tok>,
    strong: bool,
    header_markers: Vec<(String, Option<Vec<u8>>)>,
    body_markers: Vec<Vec<u8>>,
    describe: String,
}

#[derive(Clone, Debug)]
struct NetShape {
    template: u32,
    markers: Vec<Vec<u8>>,
}

/// A template skipped or partially used, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedTemplate {
    /// File.
    pub origin: String,
    /// Reason.
    pub reason: String,
}

/// Outcome of building an index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplateLoadReport {
    /// Templates indexed (at least one shape).
    pub loaded: usize,
    /// HTTP request shapes indexed.
    pub http_shapes: usize,
    /// Network shapes indexed.
    pub network_shapes: usize,
    /// Templates not indexed.
    pub skipped: Vec<SkippedTemplate>,
}

/// Accumulates templates, then builds a [`TemplateIndex`].
#[derive(Clone, Debug)]
pub struct TemplateIndexBuilder {
    cfg: TemplateConfig,
    limits: Limits,
    templates: Vec<TemplateInfo>,
    ids: HashSet<String>,
    http: Vec<HttpShape>,
    net: Vec<NetShape>,
    report: TemplateLoadReport,
    files_read: usize,
}

/// The built reverse index.
#[derive(Clone, Debug)]
pub struct TemplateIndex {
    cfg: TemplateConfig,
    max_body_bytes: usize,
    templates: Vec<TemplateInfo>,
    http: Vec<HttpShape>,
    http_ac: Option<AhoCorasick>,
    http_pattern_shapes: Vec<Vec<u32>>,
    http_unanchored: Vec<u32>,
    net: Vec<NetShape>,
    net_ac: Option<AhoCorasick>,
    net_pattern_shapes: Vec<Vec<u32>>,
}

impl Default for TemplateIndex {
    fn default() -> Self {
        TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default())
            .build()
            .0
    }
}

fn s(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn str_list(v: Option<&Value>, max: usize) -> Vec<String> {
    match v {
        Some(Value::Sequence(seq)) => seq.iter().take(max).filter_map(|x| s(Some(x))).collect(),
        Some(other) => s(Some(other))
            .map(|x| {
                x.split(',')
                    .map(|p| p.trim().to_owned())
                    .filter(|p| !p.is_empty())
                    .take(max)
                    .collect()
            })
            .unwrap_or_default(),
        None => Vec::new(),
    }
}

const CONTEXT_PLACEHOLDERS: &[&str] = &[
    "BaseURL",
    "RootURL",
    "Hostname",
    "Host",
    "Port",
    "Scheme",
    "FQDN",
    "RDN",
    "DN",
    "SD",
    "tld",
    "Path",
    "File",
    "interactsh-url",
];

struct Subst<'a> {
    vars: &'a BTreeMap<String, String>,
    payloads: &'a BTreeMap<String, Vec<String>>,
    max: usize,
}

/// Tokenises a template string into one or more token lists (payload expansion).
fn tokenize(text: &str, sub: &Subst<'_>) -> Vec<Vec<Tok>> {
    let mut variants: Vec<Vec<Tok>> = vec![Vec::new()];
    let push = |variants: &mut Vec<Vec<Tok>>, t: Tok| {
        for v in variants.iter_mut() {
            match (&t, v.last_mut()) {
                (Tok::Wild, Some(Tok::Wild)) => {}
                (Tok::Lit(l), Some(Tok::Lit(prev))) => prev.extend_from_slice(l),
                _ => v.push(t.clone()),
            }
        }
    };
    let mut rest = text;
    let mut first = true;
    while !rest.is_empty() {
        let Some(open) = rest.find("{{") else {
            push(&mut variants, Tok::Lit(rest.as_bytes().to_vec()));
            break;
        };
        let (before, after_open) = rest.split_at(open);
        if !before.is_empty() {
            push(&mut variants, Tok::Lit(before.as_bytes().to_vec()));
        }
        let after_open = after_open.get(2..).unwrap_or("");
        let Some(close) = after_open.find("}}") else {
            push(
                &mut variants,
                Tok::Lit(format!("{{{{{after_open}").into_bytes()),
            );
            break;
        };
        let name = after_open.get(..close).unwrap_or("").trim();
        rest = after_open.get(close + 2..).unwrap_or("");
        let at_start = first && before.is_empty();
        first = false;
        if name == "RootURL" && at_start {
            continue;
        }
        if CONTEXT_PLACEHOLDERS.contains(&name) {
            push(&mut variants, Tok::Wild);
            continue;
        }
        if let Some(v) = sub.vars.get(name) {
            push(&mut variants, Tok::Lit(v.as_bytes().to_vec()));
            continue;
        }
        if let Some(list) = sub.payloads.get(name)
            && !list.is_empty()
            && variants.len().saturating_mul(list.len()) <= sub.max
        {
            let mut next = Vec::with_capacity(variants.len() * list.len());
            for v in &variants {
                for item in list {
                    let mut nv = vec![v.clone()];
                    if item.contains("{{") {
                        push(&mut nv, Tok::Wild);
                    } else {
                        push(&mut nv, Tok::Lit(item.as_bytes().to_vec()));
                    }
                    next.extend(nv);
                }
            }
            variants = next;
            continue;
        }
        push(&mut variants, Tok::Wild);
    }
    variants
}

fn decode_toks(toks: &[Tok]) -> Vec<Tok> {
    toks.iter()
        .map(|t| match t {
            Tok::Lit(l) => Tok::Lit(url_decode(l, usize::MAX)),
            Tok::Wild => Tok::Wild,
        })
        .collect()
}

fn longest_lit(toks: &[Tok]) -> Option<&[u8]> {
    toks.iter()
        .filter_map(|t| match t {
            Tok::Lit(l) => Some(l.as_slice()),
            Tok::Wild => None,
        })
        .max_by_key(|l| l.len())
}

fn alnum_count(toks: &[Tok]) -> usize {
    toks.iter()
        .map(|t| match t {
            Tok::Lit(l) => l.iter().filter(|b| b.is_ascii_alphanumeric()).count(),
            Tok::Wild => 0,
        })
        .sum()
}

fn toks_to_string(toks: &[Tok]) -> String {
    toks.iter()
        .map(|t| match t {
            Tok::Lit(l) => String::from_utf8_lossy(l).into_owned(),
            Tok::Wild => "*".to_owned(),
        })
        .collect()
}

/// Whole-string glob match where `Wild` matches any bytes (greedy leftmost is exact for
/// single-kind wildcards).
fn glob_match(toks: &[Tok], s: &[u8]) -> bool {
    let leading = matches!(toks.first(), Some(Tok::Wild));
    let trailing = matches!(toks.last(), Some(Tok::Wild));
    let lits: Vec<&[u8]> = toks
        .iter()
        .filter_map(|t| match t {
            Tok::Lit(l) => Some(l.as_slice()),
            Tok::Wild => None,
        })
        .collect();
    if lits.is_empty() {
        return leading || trailing || s.is_empty();
    }
    let n = lits.len();
    let mut pos = 0usize;
    for (i, lit) in lits.iter().enumerate() {
        let first = i == 0;
        let last = i + 1 == n;
        if first && !leading {
            if !s.starts_with(lit) {
                return false;
            }
            pos = lit.len();
            if last {
                return trailing || pos == s.len();
            }
            continue;
        }
        if last && !trailing {
            return s.len() >= pos.saturating_add(lit.len()) && s.ends_with(lit);
        }
        match s.get(pos..).and_then(|rest| memmem::find(rest, lit)) {
            Some(f) => pos = pos.saturating_add(f).saturating_add(lit.len()),
            None => return false,
        }
    }
    true
}

struct RawReq {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

fn parse_raw_request(raw: &str) -> Option<RawReq> {
    let text = raw.replace("\r\n", "\n");
    let mut lines = text.split('\n').peekable();
    while let Some(l) = lines.peek() {
        if l.trim().is_empty() || l.trim_start().starts_with('@') {
            lines.next();
        } else {
            break;
        }
    }
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let mut headers = Vec::new();
    for l in lines.by_ref() {
        if l.trim().is_empty() {
            break;
        }
        if let Some((n, v)) = l.split_once(':') {
            headers.push((n.trim().to_owned(), v.trim().to_owned()));
        }
        if headers.len() > 64 {
            break;
        }
    }
    let body: Vec<&str> = lines.collect();
    Some(RawReq {
        method,
        target,
        headers,
        body: body.join("\n").trim_end().to_owned(),
    })
}

impl TemplateIndexBuilder {
    /// A builder with the given settings.
    pub fn new(cfg: TemplateConfig, limits: Limits) -> Self {
        Self {
            cfg,
            limits,
            templates: Vec::new(),
            ids: HashSet::new(),
            http: Vec::new(),
            net: Vec::new(),
            report: TemplateLoadReport::default(),
            files_read: 0,
        }
    }

    fn skip(&mut self, origin: &str, reason: impl Into<String>) {
        if self.report.skipped.len() < 100_000 {
            self.report.skipped.push(SkippedTemplate {
                origin: origin.to_owned(),
                reason: reason.into(),
            });
        }
    }

    /// Adds one template. Returns the number of shapes indexed; a template that cannot be
    /// used is recorded in the report and `Err` returns the reason.
    pub fn add_yaml(&mut self, origin: &str, text: &str) -> Result<usize, String> {
        let r = self.add_inner(origin, text);
        if let Err(reason) = &r {
            self.skip(origin, reason.clone());
        }
        r
    }

    fn add_inner(&mut self, origin: &str, text: &str) -> Result<usize, String> {
        if text.len() > self.limits.max_template_file_bytes {
            return Err(format!(
                "file is {} bytes, the limit is {}",
                text.len(),
                self.limits.max_template_file_bytes
            ));
        }
        let v: Value = serde_yaml_ng::from_str(text).map_err(|e| format!("not YAML: {e}"))?;
        let id = s(v.get("id")).ok_or("missing `id`")?;
        if self.ids.contains(&id) {
            return Err(format!("duplicate template id `{id}`"));
        }
        let info = v.get("info");
        let class = info.and_then(|i| i.get("classification"));
        let mut vulns: Vec<String> = Vec::new();
        for c in str_list(class.and_then(|c| c.get("cve-id")), 32) {
            let n = normalize_vuln_id(&c);
            if is_cve(&n) && !vulns.contains(&n) {
                vulns.push(n);
            }
        }
        let id_norm = normalize_vuln_id(&id);
        if is_cve(&id_norm) && !vulns.contains(&id_norm) {
            vulns.push(id_norm);
        }
        let meta = info.and_then(|i| i.get("metadata"));
        let product = match (
            s(meta.and_then(|m| m.get("vendor"))),
            s(meta.and_then(|m| m.get("product"))),
        ) {
            (Some(vd), Some(p)) => Some(format!("{vd} {p}")),
            (None, Some(p)) => Some(p),
            _ => None,
        };
        let template_no = u32::try_from(self.templates.len()).unwrap_or(u32::MAX);
        let tinfo = TemplateInfo {
            id: id.clone(),
            name: s(info.and_then(|i| i.get("name"))),
            severity: s(info.and_then(|i| i.get("severity"))),
            vulns,
            cwe: str_list(class.and_then(|c| c.get("cwe-id")), 16),
            product,
            references: str_list(info.and_then(|i| i.get("reference")), 32),
            tags: str_list(info.and_then(|i| i.get("tags")), 64),
            origin: origin.to_owned(),
        };
        let mut vars = BTreeMap::new();
        if let Some(Value::Mapping(m)) = v.get("variables") {
            for (k, val) in m.iter().take(64) {
                if let (Some(k), Some(val)) = (s(Some(k)), s(Some(val)))
                    && !val.contains("{{")
                {
                    vars.insert(k, val);
                }
            }
        }
        let max_shapes = self.limits.max_shapes_per_template.max(1);
        let mut http_shapes: Vec<HttpShape> = Vec::new();
        let mut net_shapes: Vec<NetShape> = Vec::new();
        let mut generic_dropped = 0usize;
        let blocks = [v.get("http"), v.get("requests")];
        for block in blocks.into_iter().flatten() {
            let Value::Sequence(reqs) = block else {
                continue;
            };
            for req in reqs.iter().take(64) {
                let mut payloads = BTreeMap::new();
                if let Some(Value::Mapping(m)) = req.get("payloads") {
                    for (k, val) in m.iter().take(16) {
                        if let (Some(k), Value::Sequence(items)) = (s(Some(k)), val) {
                            payloads.insert(
                                k,
                                items
                                    .iter()
                                    .take(max_shapes)
                                    .filter_map(|x| s(Some(x)))
                                    .collect(),
                            );
                        }
                    }
                }
                let sub = Subst {
                    vars: &vars,
                    payloads: &payloads,
                    max: max_shapes,
                };
                let mut reqs_here: Vec<RawReq> = Vec::new();
                if let Some(Value::Sequence(raws)) = req.get("raw") {
                    for r in raws.iter().take(32) {
                        if let Some(parsed) = s(Some(r)).as_deref().and_then(parse_raw_request) {
                            reqs_here.push(parsed);
                        }
                    }
                } else {
                    let method = s(req.get("method")).unwrap_or_else(|| "GET".into());
                    let mut headers = Vec::new();
                    if let Some(Value::Mapping(h)) = req.get("headers") {
                        for (k, val) in h.iter().take(64) {
                            if let (Some(k), Some(val)) = (s(Some(k)), s(Some(val))) {
                                headers.push((k, val));
                            }
                        }
                    }
                    let body = s(req.get("body")).unwrap_or_default();
                    for p in str_list(req.get("path"), 64) {
                        reqs_here.push(RawReq {
                            method: method.clone(),
                            target: p,
                            headers: headers.clone(),
                            body: body.clone(),
                        });
                    }
                }
                for rr in reqs_here {
                    for shape in self.http_shapes_for(&rr, &sub, template_no) {
                        if http_shapes.len() + net_shapes.len() >= max_shapes {
                            break;
                        }
                        match shape {
                            Some(sh) => http_shapes.push(sh),
                            None => generic_dropped += 1,
                        }
                    }
                }
            }
        }
        for key in ["network", "tcp"] {
            let Some(Value::Sequence(blocks)) = v.get(key) else {
                continue;
            };
            for b in blocks.iter().take(32) {
                let Some(Value::Sequence(inputs)) = b.get("inputs") else {
                    continue;
                };
                for inp in inputs.iter().take(32) {
                    let Some(data) = s(inp.get("data")) else {
                        continue;
                    };
                    let is_hex = s(inp.get("type")).is_some_and(|t| t.eq_ignore_ascii_case("hex"));
                    let markers: Vec<Vec<u8>> = if is_hex {
                        if data.contains("{{") {
                            continue;
                        }
                        let compact: String = data.chars().filter(|c| !c.is_whitespace()).collect();
                        let bytes = crate::transform::apply_chain(
                            vec![crate::transform::Val::Bytes(std::borrow::Cow::Owned(
                                compact.into_bytes(),
                            ))],
                            &[crate::transform::Transform::HexDecode],
                            &self.limits,
                        );
                        bytes
                            .into_iter()
                            .map(|v| v.bytes().into_owned())
                            .filter(|b| b.len() >= self.cfg.min_payload_marker)
                            .collect()
                    } else {
                        let unescaped = data.replace("\\r", "\r").replace("\\n", "\n");
                        tokenize(
                            &unescaped,
                            &Subst {
                                vars: &vars,
                                payloads: &BTreeMap::new(),
                                max: 1,
                            },
                        )
                        .into_iter()
                        .next()
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|t| match t {
                            Tok::Lit(l) if l.len() >= self.cfg.min_payload_marker => Some(l),
                            _ => None,
                        })
                        .take(4)
                        .collect()
                    };
                    if !markers.is_empty() && http_shapes.len() + net_shapes.len() < max_shapes {
                        net_shapes.push(NetShape {
                            template: template_no,
                            markers,
                        });
                    }
                }
            }
        }
        if http_shapes.is_empty() && net_shapes.is_empty() {
            return Err(if generic_dropped > 0 {
                format!("no distinctive request shape ({generic_dropped} generic shapes dropped)")
            } else {
                "no supported request (http, requests, network or tcp)".to_owned()
            });
        }
        let n = http_shapes.len() + net_shapes.len();
        self.report.loaded += 1;
        self.report.http_shapes += http_shapes.len();
        self.report.network_shapes += net_shapes.len();
        self.ids.insert(id);
        self.templates.push(tinfo);
        self.http.extend(http_shapes);
        self.net.extend(net_shapes);
        Ok(n)
    }

    fn http_shapes_for(
        &self,
        rr: &RawReq,
        sub: &Subst<'_>,
        template: u32,
    ) -> Vec<Option<HttpShape>> {
        let mut header_markers = Vec::new();
        for (name, value) in &rr.headers {
            let lower = name.to_ascii_lowercase();
            if self
                .cfg
                .generic_headers
                .iter()
                .any(|g| g.eq_ignore_ascii_case(&lower))
            {
                continue;
            }
            let toks = tokenize(value, sub).into_iter().next().unwrap_or_default();
            let lit = longest_lit(&toks)
                .filter(|l| l.len() >= 3)
                .map(<[u8]>::to_vec);
            header_markers.push((lower, lit));
        }
        let mut body_markers: Vec<Vec<u8>> = tokenize(&rr.body, sub)
            .into_iter()
            .next()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|t| match t {
                Tok::Lit(l) if l.len() >= self.cfg.min_body_marker => Some(l),
                _ => None,
            })
            .collect();
        body_markers.sort_by_key(|b| std::cmp::Reverse(b.len()));
        body_markers.truncate(3);
        let method = rr.method.to_ascii_uppercase();
        tokenize(&rr.target, sub)
            .into_iter()
            .map(|mut raw| {
                // Targets written without a leading placeholder are origin-form: anchored.
                if let Some(Tok::Lit(l)) = raw.first_mut() {
                    let stripped = origin_form(l).to_vec();
                    *l = stripped;
                }
                let strong = alnum_count(&raw) >= self.cfg.strong_path_literal;
                if !strong && header_markers.is_empty() && body_markers.is_empty() {
                    return None;
                }
                let decoded = decode_toks(&raw);
                let describe = format!("{method} {}", toks_to_string(&raw));
                Some(HttpShape {
                    template,
                    method: method.clone(),
                    raw,
                    decoded,
                    strong,
                    header_markers: header_markers.clone(),
                    body_markers: body_markers.clone(),
                    describe,
                })
            })
            .collect()
    }

    /// Reads every `.yaml` / `.yml` file under `dir` (recursively, symlinks not followed,
    /// bounded by the limits). Unusable files are recorded in the report.
    pub fn add_dir(&mut self, dir: &Path) -> std::io::Result<()> {
        self.walk(dir, 0)
    }

    fn walk(&mut self, dir: &Path, depth: usize) -> std::io::Result<()> {
        if depth > self.limits.max_template_dir_depth {
            return Ok(());
        }
        let mut entries: Vec<_> = std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            if self.files_read >= self.limits.max_template_files {
                self.skip(&p.display().to_string(), "template file limit reached");
                return Ok(());
            }
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                self.walk(&p, depth + 1)?;
                continue;
            }
            if !meta.is_file()
                || !p
                    .extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| x == "yaml" || x == "yml")
            {
                continue;
            }
            self.files_read += 1;
            let origin = p.display().to_string();
            if meta.len() > self.limits.max_template_file_bytes as u64 {
                self.skip(&origin, format!("file is {} bytes", meta.len()));
                continue;
            }
            match std::fs::read_to_string(&p) {
                Ok(text) => {
                    let _ = self.add_yaml(&origin, &text);
                }
                Err(e) => self.skip(&origin, format!("cannot read: {e}")),
            }
        }
        Ok(())
    }

    /// Builds the index and returns it with the load report.
    pub fn build(self) -> (TemplateIndex, TemplateLoadReport) {
        let build_ac = |pats: &[Vec<u8>]| -> Option<AhoCorasick> {
            if pats.is_empty() {
                return None;
            }
            match AhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .ascii_case_insensitive(true)
                .build(pats)
            {
                Ok(ac) => Some(ac),
                Err(e) => {
                    tracing::warn!(error = %e, patterns = pats.len(), "template prefilter not built; anchored shapes disabled");
                    None
                }
            }
        };
        let mut lits: BTreeMap<Vec<u8>, Vec<u32>> = BTreeMap::new();
        let mut unanchored = Vec::new();
        for (i, sh) in self.http.iter().enumerate() {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            let a = longest_lit(&sh.raw).filter(|l| l.len() >= 3);
            let b = longest_lit(&sh.decoded).filter(|l| l.len() >= 3);
            match (a, b) {
                (Some(a), Some(b)) => {
                    for l in [a, b] {
                        let e = lits.entry(l.to_ascii_lowercase()).or_default();
                        if e.last() != Some(&i) {
                            e.push(i);
                        }
                    }
                }
                _ => unanchored.push(i),
            }
        }
        let (pats, shapes): (Vec<Vec<u8>>, Vec<Vec<u32>>) = lits.into_iter().unzip();
        let mut net_lits: BTreeMap<Vec<u8>, Vec<u32>> = BTreeMap::new();
        for (i, sh) in self.net.iter().enumerate() {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            if let Some(m) = sh.markers.iter().max_by_key(|m| m.len()) {
                net_lits.entry(m.to_ascii_lowercase()).or_default().push(i);
            }
        }
        let (net_pats, net_shapes): (Vec<Vec<u8>>, Vec<Vec<u32>>) = net_lits.into_iter().unzip();
        let index = TemplateIndex {
            http_ac: build_ac(&pats),
            http_pattern_shapes: shapes,
            http_unanchored: unanchored,
            net_ac: build_ac(&net_pats),
            net_pattern_shapes: net_shapes,
            cfg: self.cfg,
            max_body_bytes: self.limits.max_body_bytes,
            templates: self.templates,
            http: self.http,
            net: self.net,
        };
        tracing::debug!(
            loaded = self.report.loaded,
            http_shapes = self.report.http_shapes,
            network_shapes = self.report.network_shapes,
            skipped = self.report.skipped.len(),
            "template index built"
        );
        (index, self.report)
    }
}

impl TemplateIndex {
    /// Templates indexed.
    pub fn templates(&self) -> &[TemplateInfo] {
        &self.templates
    }

    /// Contributions for every template whose request shape the observation matches (one
    /// per template, best shape).
    pub fn match_observation(&self, obs: &Observation) -> Vec<Contribution> {
        let mut best: BTreeMap<u32, (f64, String)> = BTreeMap::new();
        if let Some(http) = &obs.http {
            let body = http
                .body_prefix
                .get(..http.body_prefix.len().min(self.max_body_bytes))
                .unwrap_or_default();
            let raw = origin_form(&http.target);
            let decoded = url_decode(raw, usize::MAX);
            let mut cands: Vec<u32> = self.http_unanchored.clone();
            if let Some(ac) = &self.http_ac {
                for hay in [raw, decoded.as_slice()] {
                    for m in ac.find_overlapping_iter(hay) {
                        if let Some(list) = self.http_pattern_shapes.get(m.pattern().as_usize()) {
                            cands.extend_from_slice(list);
                        }
                    }
                }
            }
            cands.sort_unstable();
            cands.dedup();
            for c in cands {
                let Some(sh) = self.http.get(c as usize) else {
                    continue;
                };
                if !sh.method.eq_ignore_ascii_case(&http.method) {
                    continue;
                }
                if !(glob_match(&sh.raw, raw) || glob_match(&sh.decoded, &decoded)) {
                    continue;
                }
                let mut matched: Vec<String> = Vec::new();
                for (name, lit) in &sh.header_markers {
                    let hit = http.headers.iter().any(|h| {
                        h.name.eq_ignore_ascii_case(name)
                            && lit
                                .as_ref()
                                .is_none_or(|l| memmem::find(&h.value, l).is_some())
                    });
                    if hit {
                        matched.push(format!("header {name}"));
                    }
                }
                for m in &sh.body_markers {
                    if memmem::find(body, m).is_some() {
                        matched.push(format!("body \"{}\"", String::from_utf8_lossy(m)));
                    }
                }
                if !sh.strong && matched.is_empty() {
                    continue;
                }
                let mut conf = self.cfg.base_confidence;
                if !matched.is_empty() {
                    conf += self.cfg.marker_bonus;
                }
                let conf = conf.min(self.cfg.max_confidence);
                let why = if matched.is_empty() {
                    format!("request shape `{}` matched", sh.describe)
                } else {
                    format!(
                        "request shape `{}` matched with markers: {}",
                        sh.describe,
                        matched.join(", ")
                    )
                };
                let e = best.entry(sh.template).or_insert((0.0, String::new()));
                if conf > e.0 {
                    *e = (conf, why);
                }
            }
        }
        if !obs.payload.is_empty()
            && let Some(ac) = &self.net_ac
        {
            let mut cands: Vec<u32> = Vec::new();
            for m in ac.find_overlapping_iter(&obs.payload) {
                if let Some(list) = self.net_pattern_shapes.get(m.pattern().as_usize()) {
                    cands.extend_from_slice(list);
                }
            }
            cands.sort_unstable();
            cands.dedup();
            for c in cands {
                let Some(sh) = self.net.get(c as usize) else {
                    continue;
                };
                if sh
                    .markers
                    .iter()
                    .all(|m| memmem::find(&obs.payload, m).is_some())
                {
                    let conf = (self.cfg.base_confidence + self.cfg.marker_bonus)
                        .min(self.cfg.max_confidence);
                    let e = best.entry(sh.template).or_insert((0.0, String::new()));
                    if conf > e.0 {
                        *e = (conf, "network payload markers matched".to_owned());
                    }
                }
            }
        }
        best.into_iter()
            .filter_map(|(t, (conf, why))| {
                let info = self.templates.get(t as usize)?;
                let mut c = Contribution::new(SourceKind::ScannerTemplate, &info.id, conf);
                c.title.clone_from(&info.name);
                c.vulns.clone_from(&info.vulns);
                c.product.clone_from(&info.product);
                c.stage = Some(Stage::Check);
                c.techniques = self
                    .cfg
                    .techniques
                    .iter()
                    .filter(|t| valid_technique(t))
                    .cloned()
                    .collect();
                c.references.clone_from(&info.references);
                c.evidence.push(why);
                Some(c)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(s: &str) -> Vec<Tok> {
        tokenize(
            s,
            &Subst {
                vars: &BTreeMap::new(),
                payloads: &BTreeMap::new(),
                max: 8,
            },
        )
        .remove(0)
    }

    #[test]
    fn tokenizing() {
        assert_eq!(
            toks("{{BaseURL}}/a/{{randstr}}.php"),
            vec![
                Tok::Wild,
                Tok::Lit(b"/a/".to_vec()),
                Tok::Wild,
                Tok::Lit(b".php".to_vec())
            ]
        );
        assert_eq!(toks("{{RootURL}}/x"), vec![Tok::Lit(b"/x".to_vec())]);
        assert_eq!(toks("/x{{"), vec![Tok::Lit(b"/x{{".to_vec())]);
    }

    #[test]
    fn payload_expansion_is_bounded() {
        let mut payloads = BTreeMap::new();
        payloads.insert("p".to_owned(), vec!["/a".to_owned(), "/b".to_owned()]);
        let sub = Subst {
            vars: &BTreeMap::new(),
            payloads: &payloads,
            max: 8,
        };
        let v = tokenize("{{BaseURL}}{{p}}/x{{p}}", &sub);
        assert_eq!(v.len(), 4);
        let sub = Subst {
            vars: &BTreeMap::new(),
            payloads: &payloads,
            max: 3,
        };
        assert_eq!(tokenize("{{p}}{{p}}", &sub).len(), 2);
    }

    #[test]
    fn globbing() {
        let t = toks("{{BaseURL}}/a/{{x}}/b");
        assert!(glob_match(&t, b"/a/zz/b"));
        assert!(glob_match(&t, b"/base/a/zz/b"));
        assert!(!glob_match(&t, b"/a/zz/b/c"));
        let t = toks("/a/{{x}}/b");
        assert!(!glob_match(&t, b"/base/a/zz/b"));
        assert!(glob_match(&t, b"/a//b"));
        let t = toks("/abc");
        assert!(glob_match(&t, b"/abc"));
        assert!(!glob_match(&t, b"/abcd"));
        let t = toks("/ab{{x}}ab");
        assert!(glob_match(&t, b"/abab"));
        assert!(!glob_match(&t, b"/ab"));
    }

    #[test]
    fn raw_requests_parse() {
        let r = parse_raw_request(
            "@timeout: 5s\nPOST /x?y=1 HTTP/1.1\nHost: {{Hostname}}\nX-T: v\n\nbody line\n",
        )
        .unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.target, "/x?y=1");
        assert_eq!(r.headers.len(), 2);
        assert_eq!(r.body, "body line");
        assert_eq!(origin_form(b"HTTP://h:80/p?q"), b"/p?q");
        assert_eq!(origin_form(b"https://h"), b"/");
    }
}
