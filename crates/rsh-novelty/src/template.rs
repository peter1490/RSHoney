//! Structural templating: a stable, versioned reduction of a request.
//!
//! Literal path segments are kept; variable segments, parameter values and body values become
//! typed placeholders with length buckets (`{int:s}`, `{hex:m}`, `{text:l:a;a|a}`…), so repeats
//! of one exploit with different addresses, tokens or padding collapse to one template. Free
//! text keeps a short *skeleton* of its metacharacters (alphanumeric runs collapse to `a`), so
//! two different injections into the same parameter stay apart.
//!
//! * `id` — hash of the template with length buckets (rarity is counted per id);
//! * `family` — the same with buckets erased (variants on either side of a bucket boundary);
//! * `route` — product, method and path family (key of the length baselines);
//! * `sketch` — MinHash of the normalised payload (query values and body), used to split one
//!   template into clusters of similar payloads.
//!
//! The format is versioned by [`TEMPLATE_VERSION`]; the version is part of every identifier.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::decode::decode_layers;
use crate::features::form_pairs;
use crate::hashing::stable_id;
use crate::http::{BodyClass, HttpView};
use crate::observation::Observation;
use crate::sketch::BodySketch;

/// Version of the templating rules. Bumping it changes every identifier.
pub const TEMPLATE_VERSION: u32 = 1;

/// Templating caps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TemplateConfig {
    /// Path segments kept (the rest is summarised).
    pub max_segments: usize,
    /// Query, form and JSON parameters kept.
    pub max_params: usize,
    /// Longest literal kept as is.
    pub max_literal: usize,
    /// Longest metacharacter skeleton kept.
    pub max_skeleton: usize,
    /// Bytes of normalised payload hashed into the sketch.
    pub sketch_bytes: usize,
    /// Longest human-readable template text.
    pub max_text: usize,
    /// Bytes of a value examined for typing.
    pub max_value_scan: usize,
}

impl Default for TemplateConfig {
    fn default() -> Self {
        Self {
            max_segments: 32,
            max_params: 32,
            max_literal: 48,
            max_skeleton: 24,
            sketch_bytes: 16 * 1024,
            max_text: 512,
            max_value_scan: 4096,
        }
    }
}

/// The template of one request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Template {
    /// [`TEMPLATE_VERSION`].
    pub version: u32,
    /// `t1-` + 16 hex digits.
    pub id: String,
    /// `f1-` + 16 hex digits (buckets erased).
    pub family: String,
    /// `r1-` + 16 hex digits (product, method, path family).
    pub route: String,
    /// Human-readable form (capped).
    pub text: String,
    /// Decoded path, lossy, capped at 512 bytes.
    pub path: String,
    /// MinHash sketch of the normalised payload.
    pub sketch: BodySketch,
}

/// Length bucket of a value: `e` (empty), `s` (≤16), `m` (≤256), `l` (≤4096), `x` (more).
pub fn bucket(len: usize) -> &'static str {
    match len {
        0 => "e",
        1..=16 => "s",
        17..=256 => "m",
        257..=4096 => "l",
        _ => "x",
    }
}

/// Builds the template of an observation. `payload_headers` are the lower-case names of
/// headers in which an extractor found payload evidence; only those enter the template.
pub fn build(
    obs: &Observation,
    http: Option<&HttpView>,
    payload_headers: &BTreeSet<String>,
    cfg: &TemplateConfig,
) -> Template {
    let raw = &obs.raw[..];
    let mut t = Dual::default();
    let mut route_path = String::new();
    let mut path_text = String::new();
    let mut payload: Vec<u8> = Vec::new();
    let method;
    match http {
        Some(v) => {
            method = v.method_str(raw);
            t.lit(&cap_str(&method, 16));
            t.lit(" ");
            let path = decode_value(v.path.slice(raw), cfg.max_value_scan.max(512), false);
            path_text = String::from_utf8_lossy(path.get(..path.len().min(512)).unwrap_or(&[]))
                .into_owned();
            path_template(&mut t, &path, cfg);
            route_path = t.family.clone();
            // Query.
            let mut params: Vec<(String, String, String)> = Vec::new();
            for q in &v.query_pairs {
                let key = decode_value(q.key.slice(raw), cfg.max_value_scan, true);
                let val = q
                    .value
                    .map(|s| decode_value(s.slice(raw), cfg.max_value_scan, true));
                if let Some(val) = &val {
                    payload.extend_from_slice(val);
                    payload.push(b'&');
                }
                params.push(param(&key, val.as_deref(), cfg));
            }
            push_params(&mut t, "?", &params, cfg);
            // Payload-carrying headers.
            let mut hdrs: Vec<(String, String, String)> = Vec::new();
            for h in &v.headers {
                let name = v.header_name(raw, h);
                if payload_headers.contains(&name) {
                    let val = decode_value(h.value.slice(raw), cfg.max_value_scan, false);
                    payload.extend_from_slice(&val);
                    payload.push(b'\n');
                    let (a, b) = placeholder(&val, cfg);
                    hdrs.push((format!("h:{name}"), a, b));
                }
            }
            push_params(&mut t, " ", &hdrs, cfg);
            // Body.
            let body = v.body.slice(raw);
            if !body.is_empty() {
                payload
                    .extend_from_slice(body.get(..body.len().min(cfg.sketch_bytes)).unwrap_or(&[]));
            }
            body_template(&mut t, obs, v, cfg);
        }
        None => {
            method = String::new();
            t.lit(&cap_str(&obs.protocol.to_ascii_lowercase(), 16));
            t.lit(" op=");
            t.lit(&cap_str(
                obs.context.operation.as_deref().unwrap_or("-"),
                48,
            ));
            let head = raw.get(..raw.len().min(64)).unwrap_or(&[]);
            let verb_len = head.iter().take_while(|b| b.is_ascii_alphabetic()).count();
            let rest = if (2..=12).contains(&verb_len)
                && head
                    .get(verb_len)
                    .is_none_or(|b| !b.is_ascii_alphanumeric())
            {
                let verb = String::from_utf8_lossy(head.get(..verb_len).unwrap_or(&[]))
                    .to_ascii_uppercase();
                t.lit(" ");
                t.lit(&verb);
                head.get(verb_len..).unwrap_or(&[])
            } else {
                head
            };
            t.lit(" shape=");
            t.lit(&byte_classes(rest, cfg.max_skeleton));
            t.both(&format!(" len={}", bucket(raw.len())), " len");
            payload.extend_from_slice(raw.get(..raw.len().min(cfg.sketch_bytes)).unwrap_or(&[]));
        }
    }
    let proto_class = if http.is_some() { "http" } else { "raw" };
    let v = TEMPLATE_VERSION.to_be_bytes();
    let id = stable_id("t1-", &[&v, proto_class.as_bytes(), t.full.as_bytes()]);
    let family = stable_id("f1-", &[&v, proto_class.as_bytes(), t.family.as_bytes()]);
    let route = stable_id(
        "r1-",
        &[
            &v,
            obs.context.product.as_bytes(),
            method.as_bytes(),
            route_path.as_bytes(),
        ],
    );
    let sketch =
        BodySketch::from_normalised(&normalise(&payload, cfg.sketch_bytes), cfg.sketch_bytes);
    Template {
        version: TEMPLATE_VERSION,
        id,
        family,
        route,
        text: cap_str(&t.full, cfg.max_text),
        path: path_text,
        sketch,
    }
}

/// The template text with buckets (`full`) and without (`family`).
#[derive(Default)]
struct Dual {
    full: String,
    family: String,
}

impl Dual {
    fn lit(&mut self, s: &str) {
        self.full.push_str(s);
        self.family.push_str(s);
    }

    fn both(&mut self, full: &str, family: &str) {
        self.full.push_str(full);
        self.family.push_str(family);
    }
}

fn cap_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// One or two percent-decoding rounds of a capped prefix of a value.
fn decode_value(b: &[u8], max: usize, plus: bool) -> Vec<u8> {
    let b = b.get(..b.len().min(max)).unwrap_or(&[]);
    let l = decode_layers(b, 0, 2, plus);
    l.last().map(|v| v.bytes.clone()).unwrap_or_default()
}

fn is_uuid(s: &[u8]) -> bool {
    s.len() == 36
        && s.iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn is_ipv4(s: &[u8]) -> bool {
    let parts: Vec<&[u8]> = s.split(|&c| c == b'.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.iter().all(u8::is_ascii_digit)
                && std::str::from_utf8(p)
                    .ok()
                    .and_then(|x| x.parse::<u16>().ok())
                    .is_some_and(|n| n <= 255)
        })
}

/// Type of a decoded value.
pub fn value_type(s: &[u8]) -> &'static str {
    let digits = s.iter().filter(|c| c.is_ascii_digit()).count();
    let alpha = s.iter().filter(|c| c.is_ascii_alphabetic()).count();
    let body = s.strip_prefix(b"-").unwrap_or(s);
    if s.is_empty() {
        "empty"
    } else if !body.is_empty() && body.iter().all(u8::is_ascii_digit) {
        "int"
    } else if !body.is_empty()
        && body.iter().all(|c| c.is_ascii_digit() || *c == b'.')
        && body.iter().filter(|&&c| c == b'.').count() == 1
    {
        "num"
    } else if is_uuid(s) {
        "uuid"
    } else if is_ipv4(s) {
        "ip"
    } else if s.eq_ignore_ascii_case(b"true") || s.eq_ignore_ascii_case(b"false") {
        "bool"
    } else if s.len() >= 8 && s.iter().all(u8::is_ascii_hexdigit) {
        "hex"
    } else if url_scheme(s) {
        "url"
    } else if s.iter().filter(|&&c| c == b'@').count() == 1
        && s.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"@._+-".contains(c))
    {
        "email"
    } else if s.iter().all(u8::is_ascii_alphanumeric) {
        // Long mixed runs, or short ones that are mostly digits (`k5000z`), are identifiers.
        let mostly_digits = s.len() >= 5 && digits >= 3 && digits.saturating_mul(2) >= s.len();
        if alpha >= 1 && ((s.len() >= 8 && digits >= 2) || mostly_digits) {
            "token"
        } else {
            "alnum"
        }
    } else if s.len() >= 16
        && s.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"+/=-_".contains(c))
    {
        "b64"
    } else if s
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || b"._~-".contains(c))
    {
        "word"
    } else {
        "text"
    }
}

fn url_scheme(s: &[u8]) -> bool {
    let n = s
        .iter()
        .take(16)
        .take_while(|c| c.is_ascii_alphabetic())
        .count();
    n >= 2 && s.get(n..n + 3) == Some(b"://")
}

/// Metacharacter skeleton: alphanumeric and URL-ish runs become `a`, whitespace runs a space,
/// non-ASCII runs `?`; other punctuation is kept.
pub fn skeleton(s: &[u8], max: usize) -> String {
    let mut out = String::new();
    let mut last: Option<char> = None;
    for &b in s.iter().take(1024) {
        let c = if b.is_ascii_alphanumeric() || b".-_:/,@~+=".contains(&b) {
            'a'
        } else if b.is_ascii_whitespace() {
            ' '
        } else if b.is_ascii_graphic() {
            char::from(b)
        } else {
            '?'
        };
        let collapsing = matches!(c, 'a' | ' ' | '?');
        if collapsing && last == Some(c) {
            continue;
        }
        last = Some(c);
        out.push(c);
        if out.len() >= max {
            out.push('…');
            break;
        }
    }
    out
}

/// Placeholder type of a value: [`value_type`] with the alphanumeric classes (`hex`, `token`,
/// `alnum`) merged, so a random identifier that happens to be all-hex, or padding made of
/// different letters, does not change the template.
fn placeholder_type(v: &[u8]) -> &'static str {
    match value_type(v) {
        "hex" | "token" | "alnum" => "alnum",
        t => t,
    }
}

/// Placeholder of a value: (with bucket, without bucket).
fn placeholder(v: &[u8], cfg: &TemplateConfig) -> (String, String) {
    let ty = placeholder_type(v);
    let b = bucket(v.len());
    if ty == "text" || ty == "url" {
        let sk = skeleton(v, cfg.max_skeleton);
        (format!("{{{ty}:{b}:{sk}}}"), format!("{{{ty}:{sk}}}"))
    } else {
        (format!("{{{ty}:{b}}}"), format!("{{{ty}}}"))
    }
}

fn is_ident(k: &[u8], max: usize) -> bool {
    !k.is_empty()
        && k.len() <= max
        && k.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-[]$:".contains(c))
        && value_type(k) != "hex"
        && value_type(k) != "uuid"
        && value_type(k) != "token"
}

/// One `key=placeholder` entry: (sort key, with bucket, without bucket).
fn param(key: &[u8], val: Option<&[u8]>, cfg: &TemplateConfig) -> (String, String, String) {
    let k = if is_ident(key, cfg.max_literal) {
        String::from_utf8_lossy(key).into_owned()
    } else {
        format!("{{key:{}}}", skeleton(key, cfg.max_skeleton))
    };
    match val {
        None => (k.clone(), k.clone(), k),
        Some(v) => {
            let (a, b) = placeholder(v, cfg);
            (k.clone(), format!("{k}={a}"), format!("{k}={b}"))
        }
    }
}

fn push_params(t: &mut Dual, sep: &str, params: &[(String, String, String)], cfg: &TemplateConfig) {
    if params.is_empty() {
        return;
    }
    let mut sorted: Vec<&(String, String, String)> = params.iter().collect();
    sorted.sort();
    sorted.dedup();
    let total = sorted.len();
    t.lit(sep);
    for (i, (_, a, b)) in sorted.iter().take(cfg.max_params).enumerate() {
        if i > 0 {
            t.lit("&");
        }
        t.both(a, b);
    }
    if total > cfg.max_params {
        t.lit(&format!("&…+{}", total - cfg.max_params));
    }
}

fn path_template(t: &mut Dual, path: &[u8], cfg: &TemplateConfig) {
    if path.is_empty() {
        t.lit("{nopath}");
        return;
    }
    let segs: Vec<&[u8]> = path.split(|&c| c == b'/').collect();
    let mut prev_dotdot = false;
    let mut collapsed = false;
    for (i, seg) in segs.iter().enumerate() {
        if i >= cfg.max_segments {
            t.lit(&format!("/…+{}", segs.len() - cfg.max_segments));
            break;
        }
        if *seg == b".." && prev_dotdot {
            // `../../..` of any depth beyond one collapses to `..+`.
            if !collapsed {
                t.lit("+");
                collapsed = true;
            }
            continue;
        }
        if i > 0 {
            t.lit("/");
        }
        if *seg == b".." {
            prev_dotdot = true;
            collapsed = false;
            t.lit("..");
            continue;
        }
        prev_dotdot = false;
        segment(t, seg, cfg);
    }
}

fn segment(t: &mut Dual, seg: &[u8], cfg: &TemplateConfig) {
    if seg.is_empty() {
        return;
    }
    let literal_chars = seg
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || b"._~-+@!,;=:$".contains(c));
    if !literal_chars || seg.len() > cfg.max_literal {
        let (a, b) = placeholder(seg, cfg);
        t.both(&a, &b);
        return;
    }
    let ty = value_type(seg);
    if matches!(ty, "int" | "uuid" | "hex" | "token" | "ip" | "num") {
        let ty = placeholder_type(seg);
        t.both(
            &format!("{{{ty}:{}}}", bucket(seg.len())),
            &format!("{{{ty}}}"),
        );
        return;
    }
    // stem.ext with a variable stem.
    if let Some(dot) = seg.iter().rposition(|&c| c == b'.')
        && dot > 0
    {
        let (stem, ext) = (
            seg.get(..dot).unwrap_or(&[]),
            seg.get(dot + 1..).unwrap_or(&[]),
        );
        if (1..=5).contains(&ext.len())
            && ext.iter().all(u8::is_ascii_alphanumeric)
            && matches!(value_type(stem), "int" | "uuid" | "hex" | "token")
        {
            let sty = placeholder_type(stem);
            t.both(
                &format!("{{{sty}:{}}}", bucket(stem.len())),
                &format!("{{{sty}}}"),
            );
            t.lit(".");
            t.lit(&String::from_utf8_lossy(ext).to_ascii_lowercase());
            return;
        }
    }
    t.lit(&String::from_utf8_lossy(seg));
}

fn body_template(t: &mut Dual, obs: &Observation, v: &HttpView, cfg: &TemplateConfig) {
    let raw = &obs.raw[..];
    let body = v.body.slice(raw);
    let class = v.body_class(raw);
    let b = bucket(body.len());
    match class {
        BodyClass::Empty => {}
        BodyClass::Form => {
            let mut params = Vec::new();
            for (k, val) in form_pairs(raw, v.body, cfg.max_params.saturating_mul(4)) {
                let key = decode_value(k.slice(raw), cfg.max_value_scan, true);
                let val = val.map(|s| decode_value(s.slice(raw), cfg.max_value_scan, true));
                params.push(param(&key, val.as_deref(), cfg));
            }
            t.lit(" body=form{");
            push_params(t, "", &params, cfg);
            t.lit("}");
        }
        BodyClass::Json => {
            let parsed: Option<serde_json::Value> = (body.len() <= 64 * 1024)
                .then(|| serde_json::from_slice(body).ok())
                .flatten();
            match parsed {
                Some(serde_json::Value::Object(map)) => {
                    let mut keys: Vec<String> = map
                        .iter()
                        .map(|(k, val)| {
                            let kk = if is_ident(k.as_bytes(), cfg.max_literal) {
                                k.clone()
                            } else {
                                "{key}".to_owned()
                            };
                            format!("{kk}:{}", json_type(val))
                        })
                        .collect();
                    keys.sort();
                    keys.dedup();
                    let total = keys.len();
                    keys.truncate(cfg.max_params);
                    t.lit(" body=json{");
                    t.lit(&keys.join(","));
                    if total > cfg.max_params {
                        t.lit(&format!(",…+{}", total - cfg.max_params));
                    }
                    t.lit("}");
                }
                Some(serde_json::Value::Array(_)) => {
                    t.both(&format!(" body=json[]:{b}"), " body=json[]")
                }
                Some(_) => t.lit(" body=json:scalar"),
                None => t.both(&format!(" body=json?:{b}"), " body=json?"),
            }
        }
        BodyClass::Xml => {
            let head = body.get(..body.len().min(4096)).unwrap_or(&[]);
            let root = xml_root(head).unwrap_or_else(|| "?".to_owned());
            t.lit(&format!(" body=xml<{}>", cap_str(&root, cfg.max_literal)));
            if find_ci(head, b"<!doctype").is_some() {
                t.lit("!doctype");
            }
        }
        BodyClass::Multipart => {
            let head = body.get(..body.len().min(64 * 1024)).unwrap_or(&[]);
            let mut parts: BTreeSet<String> = BTreeSet::new();
            let mut i = 0usize;
            while let Some(p) = find_ci(head.get(i..).unwrap_or(&[]), b"name=\"") {
                let start = i + p + 6;
                let is_file = start >= 10
                    && head
                        .get(start - 10..start - 6)
                        .is_some_and(|w| w.eq_ignore_ascii_case(b"file"));
                let end = head
                    .get(start..)
                    .and_then(|r| r.iter().take(256).position(|&c| c == b'"'))
                    .map_or(start, |e| start + e);
                let val = head.get(start..end).unwrap_or(&[]);
                let entry = if is_file {
                    let ext = val
                        .iter()
                        .rposition(|&c| c == b'.')
                        .and_then(|d| val.get(d + 1..))
                        .filter(|e| e.len() <= 8)
                        .map(|e| String::from_utf8_lossy(e).to_ascii_lowercase())
                        .unwrap_or_default();
                    format!("file:.{ext}")
                } else if is_ident(val, cfg.max_literal) {
                    String::from_utf8_lossy(val).into_owned()
                } else {
                    "{name}".to_owned()
                };
                if parts.len() < 16 {
                    parts.insert(entry);
                }
                i = end.max(start);
                if i >= head.len() {
                    break;
                }
            }
            let list: Vec<String> = parts.into_iter().collect();
            t.lit(&format!(" body=multipart{{{}}}", list.join(",")));
        }
        BodyClass::Text => t.both(&format!(" body=text:{b}"), " body=text"),
        BodyClass::Binary => {
            let magic: String = body.iter().take(2).map(|x| format!("{x:02x}")).collect();
            t.both(
                &format!(" body=binary:{b}:{magic}"),
                &format!(" body=binary:{magic}"),
            );
        }
    }
}

fn json_type(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "num",
        serde_json::Value::String(s) => match value_type(s.as_bytes()) {
            "text" => "text",
            "url" => "url",
            _ => "str",
        },
        serde_json::Value::Array(_) => "arr",
        serde_json::Value::Object(_) => "obj",
    }
}

fn xml_root(head: &[u8]) -> Option<String> {
    let mut i = 0usize;
    while i < head.len() {
        if head.get(i) == Some(&b'<') {
            let next = head.get(i + 1).copied();
            if next.is_some_and(|c| c.is_ascii_alphabetic() || c == b'_') {
                let name: Vec<u8> = head
                    .get(i + 1..)
                    .unwrap_or(&[])
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || b":_.-".contains(c))
                    .take(64)
                    .copied()
                    .collect();
                return Some(String::from_utf8_lossy(&name).into_owned());
            }
        }
        i += 1;
    }
    None
}

fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// Byte-class skeleton of binary data: letter `a`, digit `9`, space, punctuation `p`,
/// control `c`, high `h`; runs collapse.
pub fn byte_classes(s: &[u8], max: usize) -> String {
    let mut out = String::new();
    let mut last = None;
    for &b in s {
        let c = if b.is_ascii_alphabetic() {
            'a'
        } else if b.is_ascii_digit() {
            '9'
        } else if b == b' ' {
            ' '
        } else if b.is_ascii_punctuation() {
            'p'
        } else if b < 0x80 {
            'c'
        } else {
            'h'
        };
        if last == Some(c) {
            continue;
        }
        last = Some(c);
        out.push(c);
        if out.len() >= max {
            break;
        }
    }
    out
}

/// Normalises a payload for sketching: letters lower-cased, digit runs to `0`, long tokens
/// (≥ 24 base64-alphabet bytes) to `R`, runs of a repeated byte to at most three.
pub fn normalise(src: &[u8], cap: usize) -> Vec<u8> {
    let src = src
        .get(..src.len().min(cap.saturating_mul(2)))
        .unwrap_or(&[]);
    let tok = |b: u8| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b);
    let mut out = Vec::with_capacity(src.len().min(cap));
    let n = src.len();
    let mut i = 0usize;
    while i < n && out.len() < cap {
        let b = src.get(i).copied().unwrap_or(0);
        if tok(b) {
            let mut j = i;
            while j < n && src.get(j).is_some_and(|&c| tok(c)) {
                j += 1;
            }
            if j - i >= 24 {
                out.push(b'R');
            } else {
                let mut prev_digit = false;
                for &c in src.get(i..j).unwrap_or(&[]) {
                    if c.is_ascii_digit() {
                        if !prev_digit {
                            out.push(b'0');
                        }
                        prev_digit = true;
                    } else {
                        out.push(c.to_ascii_lowercase());
                        prev_digit = false;
                    }
                }
            }
            i = j;
        } else {
            let mut j = i;
            while j < n && src.get(j) == Some(&b) {
                j += 1;
            }
            for _ in 0..(j - i).min(3) {
                out.push(b);
            }
            i = j;
        }
    }
    out.truncate(cap);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpLimits, parse_http};
    use crate::observation::{Millis, ObservationContext};

    fn tpl(req: &[u8]) -> Template {
        let obs = Observation::new(
            "o",
            Millis(0),
            "http",
            req.to_vec(),
            ObservationContext::default(),
        );
        let v = parse_http(req, &HttpLimits::default());
        build(&obs, Some(&v), &BTreeSet::new(), &TemplateConfig::default())
    }

    #[test]
    fn placeholders_and_literals() {
        let t = tpl(b"GET /api/v2/users/12345/files/abz123qrs456.jsp?id=77&q=x;wget+http://203.0.113.5/a HTTP/1.1\r\n\r\n");
        assert!(
            t.text
                .starts_with("GET /api/v2/users/{int:s}/files/{alnum:s}.jsp?"),
            "{}",
            t.text
        );
        assert!(t.text.contains("id={int:s}"), "{}", t.text);
        assert!(t.text.contains("q={text:m:a;a a}"), "{}", t.text);
        assert!(
            t.id.starts_with("t1-") && t.family.starts_with("f1-") && t.route.starts_with("r1-")
        );
    }

    #[test]
    fn stable_across_addresses_tokens_and_padding() {
        let a = tpl(b"POST /vpn/x?cb=http://203.0.113.5:8080/k&t=9f8e7d6c5b4a39281706f5e4d3c2b1a0 HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nu=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&s=1");
        let b = tpl(b"POST /vpn/x?cb=http://198.51.100.77:4444/zz&t=00112233445566778899aabbccddeeff HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nu=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB&s=2");
        assert_eq!(a.id, b.id, "{} vs {}", a.text, b.text);
        assert!(
            a.sketch.similarity(&b.sketch) > 0.5,
            "{}",
            a.sketch.similarity(&b.sketch)
        );
        // A different injection shape in the same parameter is a different template.
        let c = tpl(b"POST /vpn/x?cb=${a:b}&t=00112233445566778899aabbccddeeff HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nu=AAAA&s=1");
        assert_ne!(a.id, c.id);
    }

    #[test]
    fn traversal_depth_collapses_and_buckets_split_family() {
        let a = tpl(b"GET /x/../../etc/f HTTP/1.1\r\n\r\n");
        let b = tpl(b"GET /x/../../../../etc/f HTTP/1.1\r\n\r\n");
        assert_eq!(a.id, b.id, "{} vs {}", a.text, b.text);
        let short = tpl(b"GET /p?v=AAAAAAAAAA HTTP/1.1\r\n\r\n");
        let long = tpl(format!("GET /p?v={} HTTP/1.1\r\n\r\n", "A".repeat(300)).as_bytes());
        assert_ne!(short.id, long.id);
        assert_eq!(short.family, long.family);
    }

    #[test]
    fn bodies() {
        let t = tpl(b"POST /a HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"user\":\"x\",\"n\":3,\"cmd\":\"a;b\"}");
        assert!(
            t.text.contains("body=json{cmd:text,n:num,user:str}"),
            "{}",
            t.text
        );
        let t = tpl(b"POST /a HTTP/1.1\r\nContent-Type: text/xml\r\n\r\n<?xml version=\"1.0\"?><!DOCTYPE r><soap:Envelope/>");
        assert!(
            t.text.contains("body=xml<soap:Envelope>!doctype"),
            "{}",
            t.text
        );
        let t = tpl(b"POST /up HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=b\r\n\r\n--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.JSP\"\r\n\r\nA\r\n--b--");
        assert!(t.text.contains("file:.jsp"), "{}", t.text);
    }

    #[test]
    fn non_http() {
        let obs = |raw: &[u8], op: Option<&str>| {
            let ctx = ObservationContext {
                operation: op.map(str::to_owned),
                ..Default::default()
            };
            let o = Observation::new("o", Millis(0), "smtp", raw.to_vec(), ctx);
            build(&o, None, &BTreeSet::new(), &TemplateConfig::default())
        };
        let a = obs(b"MAIL FROM:<a@203.0.113.1>\r\n", None);
        let b = obs(b"MAIL FROM:<zz@198.51.100.2>\r\n", None);
        assert_eq!(a.id, b.id, "{}", a.text);
        assert!(a.text.contains("MAIL"));
        assert_ne!(a.id, obs(b"MAIL FROM:<a@203.0.113.1>\r\n", Some("x")).id);
    }

    #[test]
    fn normalise_collapses() {
        assert_eq!(normalise(b"ABC123def 203.0.113.9", 100), b"abc0def 0.0.0.0");
        assert_eq!(
            normalise(b"x=QUFBQUFBQUFBQUFBQUFBQUFBQUFB;;;;;;", 100),
            b"R;;;"
        );
    }
}
