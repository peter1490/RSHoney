//! Template language: `${source | filter | filter:arg}` inside literal bytes.
//!
//! * `$${` writes a literal `${`; `$$` writes `$`; any other `$` is literal.
//! * Sources: a variable name, `fact.<dotted.path>`, `req.<part>`, `param.<name>`,
//!   `flow.<flow>.state`, `flow.<flow>.vars.<var>`, `body.length`, `honeytoken.<id>`,
//!   `auth.username|domain|principal|challenge`, `in.<name>` (text API inputs), and the
//!   function `request_count(scope=…, offset=…, step=…, floor=…)`.
//! * Filters: named encoders (built-in `html`, `url`, `json`, or declared in
//!   `encoders:`), `upper`, `lower`, `hex`, `base64`, `base64url`, `trim`, `truncate:N`.

use std::collections::HashMap;
use std::rc::Rc;

use base64::Engine as _;

use crate::spec::{CountScopeSpec, EncoderSpec, JsonEscapeSpec, PercentSpec};

/// Index of a variable in the compiled variable table.
pub(crate) type VarId = usize;

/// Maximum length of an expression between `${` and `}`.
const MAX_EXPR_LEN: usize = 512;
/// Maximum number of segments in one template.
const MAX_SEGMENTS: usize = 100_000;

/// A dotted path into the fact tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FactPath {
    pub dotted: String,
    pub segs: Vec<String>,
}

impl FactPath {
    pub(crate) fn parse(s: &str) -> Result<Self, String> {
        if s.is_empty() {
            return Err("empty fact path".into());
        }
        let segs: Vec<String> = s.split('.').map(str::to_owned).collect();
        if segs.iter().any(String::is_empty) {
            return Err(format!("fact path `{s}` has an empty segment"));
        }
        Ok(Self {
            dotted: s.to_owned(),
            segs,
        })
    }

    /// Looks the path up in `facts`.
    pub(crate) fn lookup<'v>(&self, facts: &'v serde_json::Value) -> Option<&'v serde_json::Value> {
        let mut cur = facts;
        for seg in &self.segs {
            cur = match cur {
                serde_json::Value::Object(map) => map.get(seg)?,
                serde_json::Value::Array(items) => items.get(seg.parse::<usize>().ok()?)?,
                _ => return None,
            };
        }
        Some(cur)
    }

    /// Scalar fact rendered as bytes.
    pub(crate) fn scalar(&self, facts: &serde_json::Value) -> Option<Vec<u8>> {
        scalar_bytes(self.lookup(facts)?)
    }
}

/// Scalar JSON value as bytes (`null`, objects and arrays are not scalars).
pub(crate) fn scalar_bytes(v: &serde_json::Value) -> Option<Vec<u8>> {
    match v {
        serde_json::Value::String(s) => Some(s.as_bytes().to_vec()),
        serde_json::Value::Number(n) => Some(n.to_string().into_bytes()),
        serde_json::Value::Bool(b) => Some(if *b {
            b"true".to_vec()
        } else {
            b"false".to_vec()
        }),
        _ => None,
    }
}

/// Part of the request a template can reflect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReqPart {
    Method,
    Target,
    Path,
    Query,
    Version,
    Body,
    Host,
    /// The `Host` header without its port.
    HostName,
    PeerIp,
    PeerPort,
    LocalIp,
    LocalPort,
    /// The local address as a URI host: IPv4 dotted, IPv6 in brackets.
    LocalHost,
    Sni,
    Header(Vec<u8>),
    QueryParam(Vec<u8>),
    Form(Vec<u8>),
    Cookie(Vec<u8>),
    /// Text of the first XML element of this name in the body.
    Xml(Vec<u8>),
}

/// Authentication outcome field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthField {
    Username,
    Domain,
    Principal,
    /// What the server sends in its next challenge: the token of a multi-leg exchange
    /// (raw bytes; templates encode it), or a fresh Digest nonce.
    Challenge,
}

/// A number of the part of a body being served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RangeField {
    First,
    Last,
    Total,
}

/// What an expression reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Var(VarId),
    Fact(FactPath),
    Req(ReqPart),
    Param(String),
    FlowState(usize),
    FlowVar(usize, String),
    BodyLength,
    /// `range.first`, `range.last`, `range.total` of the part being served.
    Range(RangeField),
    Honeytoken(usize),
    Auth(AuthField),
    Input(String),
    /// `request_count(…)`: `max(floor, offset + step × (n − 1))` for the n-th request of the
    /// scope.
    RequestCount(CountFn),
}

/// Parameters of the `request_count(…)` template function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CountFn {
    pub scope: CountScopeSpec,
    pub offset: i64,
    pub step: i64,
    pub floor: Option<i64>,
}

impl CountFn {
    /// The value for the `n`-th request (1 for the first).
    pub(crate) fn value(&self, n: i64) -> i128 {
        let v = i128::from(self.offset)
            .saturating_add(i128::from(self.step).saturating_mul(i128::from(n).saturating_sub(1)));
        match self.floor {
            Some(f) => v.max(i128::from(f)),
            None => v,
        }
    }
}

/// Parses the arguments of `request_count(…)`: `name=value` pairs separated by commas, any
/// of `scope` (`session`, `actor`, `decoy`), `offset`, `step`, `floor` (integers).
fn parse_count_fn(args: &str) -> Result<CountFn, String> {
    let mut f = CountFn {
        scope: CountScopeSpec::Session,
        offset: 1,
        step: 1,
        floor: None,
    };
    let mut seen: Vec<&str> = Vec::new();
    for arg in args.split(',').map(str::trim).filter(|a| !a.is_empty()) {
        let (name, value) = arg
            .split_once('=')
            .map(|(n, v)| (n.trim(), v.trim()))
            .ok_or_else(|| format!("`request_count` argument `{arg}` is not `name=value`"))?;
        if seen.contains(&name) {
            return Err(format!("`request_count` repeats `{name}`"));
        }
        seen.push(name);
        let int = || {
            value
                .parse::<i64>()
                .map_err(|_| format!("`request_count` `{name}` must be an integer"))
        };
        match name {
            "scope" => {
                f.scope = match value {
                    "session" => CountScopeSpec::Session,
                    "actor" => CountScopeSpec::Actor,
                    "decoy" => CountScopeSpec::Decoy,
                    _ => {
                        return Err(format!(
                            "`request_count` scope `{value}` is not session, actor or decoy"
                        ));
                    }
                }
            }
            "offset" => f.offset = int()?,
            "step" => f.step = int()?,
            "floor" => f.floor = Some(int()?),
            _ => return Err(format!("unknown `request_count` argument `{name}`")),
        }
    }
    Ok(f)
}

/// A filter applied to an expression's value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Filter {
    Encoder(usize),
    Upper,
    Lower,
    Hex,
    Base64,
    Base64Url,
    Trim,
    Truncate(usize),
}

impl Filter {
    pub(crate) fn apply(&self, encoders: &[Encoder], input: Vec<u8>) -> Vec<u8> {
        match self {
            Filter::Encoder(i) => match encoders.get(*i) {
                Some(e) => e.encode(&input),
                None => input,
            },
            Filter::Upper => input.to_ascii_uppercase(),
            Filter::Lower => input.to_ascii_lowercase(),
            Filter::Hex => hex::encode(&input).into_bytes(),
            Filter::Base64 => base64::engine::general_purpose::STANDARD
                .encode(&input)
                .into_bytes(),
            Filter::Base64Url => base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(&input)
                .into_bytes(),
            Filter::Trim => input.trim_ascii().to_vec(),
            Filter::Truncate(n) => {
                let mut v = input;
                v.truncate(*n);
                v
            }
        }
    }
}

/// `${…}` expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Expr {
    pub source: Source,
    pub filters: Vec<Filter>,
    /// Source text, for diagnostics.
    pub text: String,
}

/// Template segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Seg {
    Lit(Vec<u8>),
    Expr(Expr),
}

/// A compiled template.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Template {
    pub segs: Vec<Seg>,
}

impl Template {
    /// A template of literal bytes.
    pub(crate) fn literal(bytes: Vec<u8>) -> Self {
        Self {
            segs: vec![Seg::Lit(bytes)],
        }
    }

    /// Calls `f` on every source.
    pub(crate) fn walk(&self, f: &mut dyn FnMut(&Source)) {
        for s in &self.segs {
            if let Seg::Expr(e) = s {
                f(&e.source);
            }
        }
    }
}

/// A raw (unresolved) template piece.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RawSeg {
    Lit(Vec<u8>),
    /// Expression text and its byte offset in the source.
    Expr(String, usize),
}

/// Splits template text into literal and expression pieces.
pub(crate) fn parse_raw(src: &[u8]) -> Result<Vec<RawSeg>, String> {
    let mut out = Vec::new();
    let mut lit = Vec::new();
    let mut i = 0usize;
    while i < src.len() {
        let b = src[i];
        if b != b'$' {
            lit.push(b);
            i += 1;
            continue;
        }
        match src.get(i + 1) {
            Some(b'$') => {
                lit.push(b'$');
                i += 2;
            }
            Some(b'{') => {
                let start = i + 2;
                let rel_end = src
                    .get(start..)
                    .and_then(|rest| rest.iter().position(|&c| c == b'}'))
                    .ok_or_else(|| format!("unterminated `${{` at byte {i}"))?;
                if rel_end > MAX_EXPR_LEN {
                    return Err(format!(
                        "expression at byte {i} is longer than {MAX_EXPR_LEN}"
                    ));
                }
                let end = start + rel_end;
                let text = std::str::from_utf8(&src[start..end])
                    .map_err(|_| format!("expression at byte {i} is not UTF-8"))?;
                if !lit.is_empty() {
                    out.push(RawSeg::Lit(std::mem::take(&mut lit)));
                }
                out.push(RawSeg::Expr(text.trim().to_owned(), i));
                if out.len() > MAX_SEGMENTS {
                    return Err("too many template segments".into());
                }
                i = end + 1;
            }
            _ => {
                lit.push(b'$');
                i += 1;
            }
        }
    }
    if !lit.is_empty() {
        out.push(RawSeg::Lit(lit));
    }
    Ok(out)
}

/// Escapes bytes so that [`parse_raw`] returns them literally.
pub fn escape_template(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if b == b'$' {
            out.extend_from_slice(b"$$");
        } else {
            out.push(b);
        }
    }
    out
}

/// What names a template may use, supplied by the compiler.
pub(crate) struct Names<'a> {
    /// Variable scopes, innermost first.
    pub vars: &'a [&'a HashMap<String, VarId>],
    pub encoders: Rc<HashMap<String, usize>>,
    /// Honeytoken scopes, innermost first.
    pub honeytokens: &'a [&'a HashMap<String, usize>],
    /// Flow name → (index, state names, variable names).
    pub flows: Option<&'a HashMap<String, FlowNames>>,
    /// Parameter names of a parametric route.
    pub params: Option<&'a [String]>,
    pub allow_req: bool,
    pub allow_body_len: bool,
    pub allow_input: bool,
}

/// Names of one flow.
#[derive(Clone, Debug, Default)]
pub(crate) struct FlowNames {
    pub index: usize,
    pub states: Vec<String>,
    pub vars: Vec<String>,
}

fn parse_req_part(rest: &str) -> Result<ReqPart, String> {
    let fixed = match rest {
        "method" => Some(ReqPart::Method),
        "target" => Some(ReqPart::Target),
        "path" => Some(ReqPart::Path),
        "query" => Some(ReqPart::Query),
        "version" => Some(ReqPart::Version),
        "body" => Some(ReqPart::Body),
        "host" => Some(ReqPart::Host),
        "host_name" => Some(ReqPart::HostName),
        "peer_ip" => Some(ReqPart::PeerIp),
        "peer_port" => Some(ReqPart::PeerPort),
        "local_ip" => Some(ReqPart::LocalIp),
        "local_port" => Some(ReqPart::LocalPort),
        "local_host" => Some(ReqPart::LocalHost),
        "sni" => Some(ReqPart::Sni),
        _ => None,
    };
    if let Some(p) = fixed {
        return Ok(p);
    }
    let (ns, name) = rest
        .split_once('.')
        .ok_or_else(|| format!("unknown request part `req.{rest}`"))?;
    if name.is_empty() {
        return Err(format!("empty name in `req.{rest}`"));
    }
    let name = name.as_bytes().to_vec();
    match ns {
        "header" => Ok(ReqPart::Header(name.to_ascii_lowercase())),
        "query" => Ok(ReqPart::QueryParam(name)),
        "form" => Ok(ReqPart::Form(name)),
        "cookie" => Ok(ReqPart::Cookie(name)),
        "xml" => Ok(ReqPart::Xml(name)),
        _ => Err(format!("unknown request part `req.{rest}`")),
    }
}

/// Resolves a source path (the part of an expression before the first `|`).
pub(crate) fn resolve_source(path: &str, names: &Names<'_>) -> Result<Source, String> {
    if path.is_empty() {
        return Err("empty expression".into());
    }
    // A variable may be named `request_count…`: only a call is the function.
    if let Some(call) = path
        .strip_prefix("request_count")
        .map(str::trim_start)
        .and_then(|r| r.strip_prefix('('))
    {
        let args = call
            .strip_suffix(')')
            .ok_or_else(|| format!("`{path}`: expected `request_count(name=value, …)`"))?;
        if !names.allow_req {
            return Err(format!("`{path}`: the request is not available here"));
        }
        return parse_count_fn(args).map(Source::RequestCount);
    }
    if let Some(rest) = path.strip_prefix("fact.") {
        return FactPath::parse(rest).map(Source::Fact);
    }
    if let Some(rest) = path.strip_prefix("req.") {
        if !names.allow_req {
            return Err(format!("`{path}`: the request is not available here"));
        }
        return parse_req_part(rest).map(Source::Req);
    }
    if let Some(rest) = path.strip_prefix("param.") {
        let params = names
            .params
            .ok_or_else(|| format!("`{path}`: only parametric routes have parameters"))?;
        if !params.iter().any(|p| p == rest) {
            return Err(format!("`{path}`: the route has no parameter `{rest}`"));
        }
        return Ok(Source::Param(rest.to_owned()));
    }
    if let Some(rest) = path.strip_prefix("flow.") {
        let flows = names
            .flows
            .ok_or_else(|| format!("`{path}`: flows are not available here"))?;
        let (flow, field) = rest.split_once('.').ok_or_else(|| {
            format!("`{path}`: expected flow.<flow>.state or flow.<flow>.vars.<var>")
        })?;
        let f = flows
            .get(flow)
            .ok_or_else(|| format!("`{path}`: unknown flow `{flow}`"))?;
        if field == "state" {
            return Ok(Source::FlowState(f.index));
        }
        if let Some(var) = field.strip_prefix("vars.") {
            if !f.vars.iter().any(|v| v == var) {
                return Err(format!("`{path}`: flow `{flow}` has no variable `{var}`"));
            }
            return Ok(Source::FlowVar(f.index, var.to_owned()));
        }
        return Err(format!(
            "`{path}`: expected flow.<flow>.state or flow.<flow>.vars.<var>"
        ));
    }
    if path == "body.length" {
        if !names.allow_body_len {
            return Err("`body.length` is only available in status, headers and trailers".into());
        }
        return Ok(Source::BodyLength);
    }
    if let Some(field) = path.strip_prefix("range.") {
        if !names.allow_body_len {
            return Err("`range.*` is only available in status, headers and trailers".into());
        }
        return match field {
            "first" => Ok(Source::Range(RangeField::First)),
            "last" => Ok(Source::Range(RangeField::Last)),
            "total" => Ok(Source::Range(RangeField::Total)),
            _ => Err(format!(
                "`{path}`: expected range.first, range.last or range.total"
            )),
        };
    }
    if let Some(rest) = path.strip_prefix("honeytoken.") {
        for scope in names.honeytokens {
            if let Some(&i) = scope.get(rest) {
                return Ok(Source::Honeytoken(i));
            }
        }
        return Err(format!("unknown honeytoken `{rest}`"));
    }
    if let Some(rest) = path.strip_prefix("auth.") {
        if !names.allow_req {
            return Err(format!("`{path}`: the request is not available here"));
        }
        return match rest {
            "username" => Ok(Source::Auth(AuthField::Username)),
            "domain" => Ok(Source::Auth(AuthField::Domain)),
            "principal" => Ok(Source::Auth(AuthField::Principal)),
            "challenge" => Ok(Source::Auth(AuthField::Challenge)),
            _ => Err(format!("unknown auth field `{rest}`")),
        };
    }
    if let Some(rest) = path.strip_prefix("in.") {
        if !names.allow_input {
            return Err(format!(
                "`{path}`: inputs are only available in text templates"
            ));
        }
        if rest.is_empty() {
            return Err("empty input name".into());
        }
        return Ok(Source::Input(rest.to_owned()));
    }
    if path.contains('.') {
        return Err(format!("unknown namespace in `{path}`"));
    }
    for scope in names.vars {
        if let Some(&id) = scope.get(path) {
            return Ok(Source::Var(id));
        }
    }
    Err(format!("unknown variable `{path}`"))
}

/// Resolves a filter name (with optional `:arg`).
pub(crate) fn resolve_filter(text: &str, names: &Names<'_>) -> Result<Filter, String> {
    let (name, arg) = match text.split_once(':') {
        Some((n, a)) => (n.trim(), Some(a.trim())),
        None => (text.trim(), None),
    };
    let simple = match name {
        "upper" => Some(Filter::Upper),
        "lower" => Some(Filter::Lower),
        "hex" => Some(Filter::Hex),
        "base64" => Some(Filter::Base64),
        "base64url" => Some(Filter::Base64Url),
        "trim" => Some(Filter::Trim),
        _ => None,
    };
    if let Some(f) = simple {
        if arg.is_some() {
            return Err(format!("filter `{name}` takes no argument"));
        }
        return Ok(f);
    }
    if name == "truncate" {
        let n = arg
            .and_then(|a| a.parse::<usize>().ok())
            .ok_or_else(|| "filter `truncate` needs a numeric argument, `truncate:N`".to_owned())?;
        return Ok(Filter::Truncate(n));
    }
    if let Some(&i) = names.encoders.get(name) {
        if arg.is_some() {
            return Err(format!("encoder `{name}` takes no argument"));
        }
        return Ok(Filter::Encoder(i));
    }
    Err(format!("unknown filter `{name}`"))
}

/// Parses an expression (`source | filter …`).
pub(crate) fn parse_expr(text: &str, names: &Names<'_>) -> Result<Expr, String> {
    let mut parts = text.split('|');
    let src = parts.next().unwrap_or("").trim();
    let source = resolve_source(src, names)?;
    let mut filters = Vec::new();
    for f in parts {
        filters.push(resolve_filter(f, names)?);
    }
    Ok(Expr {
        source,
        filters,
        text: text.to_owned(),
    })
}

/// Compiles template bytes against `names`.
pub(crate) fn compile_bytes(src: &[u8], names: &Names<'_>) -> Result<Template, String> {
    let raw = parse_raw(src)?;
    let mut segs = Vec::with_capacity(raw.len());
    for r in raw {
        match r {
            RawSeg::Lit(b) => segs.push(Seg::Lit(b)),
            RawSeg::Expr(text, at) => {
                let e = parse_expr(&text, names).map_err(|m| format!("at byte {at}: {m}"))?;
                segs.push(Seg::Expr(e));
            }
        }
    }
    Ok(Template { segs })
}

// ---------------------------------------------------------------------------------------------
// Encoders
// ---------------------------------------------------------------------------------------------

/// A compiled encoder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Encoder {
    /// Per-byte replacement table (256 entries).
    Escape(Vec<Option<Vec<u8>>>),
    Percent {
        keep: Vec<bool>,
        upper: bool,
        space_as_plus: bool,
    },
    Json(JsonEscapeSpec),
}

/// Names of the built-in encoders.
pub(crate) const BUILTIN_ENCODERS: [&str; 3] = ["html", "url", "json"];

impl Encoder {
    /// The built-in encoders, in [`BUILTIN_ENCODERS`] order.
    pub(crate) fn builtins() -> Vec<Encoder> {
        let mut table: Vec<Option<Vec<u8>>> = vec![None; 256];
        for (b, rep) in [
            (b'&', &b"&amp;"[..]),
            (b'<', b"&lt;"),
            (b'>', b"&gt;"),
            (b'"', b"&quot;"),
            (b'\'', b"&#39;"),
        ] {
            table[usize::from(b)] = Some(rep.to_vec());
        }
        let html = Encoder::Escape(table);
        let url = Encoder::from_percent(&PercentSpec {
            keep_alnum: true,
            keep: "-._~".into(),
            upper: true,
            space_as_plus: false,
        });
        let json = Encoder::Json(JsonEscapeSpec::default());
        vec![html, url, json]
    }

    fn from_percent(p: &PercentSpec) -> Encoder {
        let mut keep = vec![false; 256];
        for b in 0u8..=255 {
            if p.keep_alnum && b.is_ascii_alphanumeric() {
                keep[usize::from(b)] = true;
            }
        }
        for b in p.keep.bytes() {
            keep[usize::from(b)] = true;
        }
        Encoder::Percent {
            keep,
            upper: p.upper,
            space_as_plus: p.space_as_plus,
        }
    }

    /// Compiles an encoder declaration.
    pub(crate) fn compile(spec: &EncoderSpec) -> Result<Encoder, String> {
        let set = usize::from(spec.escape.is_some())
            + usize::from(spec.percent.is_some())
            + usize::from(spec.json.is_some());
        if set != 1 {
            return Err("an encoder sets exactly one of `escape`, `percent`, `json`".into());
        }
        if let Some(map) = &spec.escape {
            let mut table: Vec<Option<Vec<u8>>> = vec![None; 256];
            for (k, v) in map {
                let kb = k.as_bytes();
                let [b] = kb else {
                    return Err(format!("escape key `{k}` must be exactly one byte"));
                };
                table[usize::from(*b)] = Some(v.as_bytes().to_vec());
            }
            return Ok(Encoder::Escape(table));
        }
        if let Some(p) = &spec.percent {
            if !p.keep.is_ascii() {
                return Err("percent `keep` must be ASCII".into());
            }
            return Ok(Encoder::from_percent(p));
        }
        match &spec.json {
            Some(j) => Ok(Encoder::Json(j.clone())),
            None => Err("an encoder sets exactly one of `escape`, `percent`, `json`".into()),
        }
    }

    /// Encodes `input`.
    pub(crate) fn encode(&self, input: &[u8]) -> Vec<u8> {
        match self {
            Encoder::Escape(table) => {
                let mut out = Vec::with_capacity(input.len());
                for &b in input {
                    match table.get(usize::from(b)).and_then(Option::as_ref) {
                        Some(rep) => out.extend_from_slice(rep),
                        None => out.push(b),
                    }
                }
                out
            }
            Encoder::Percent {
                keep,
                upper,
                space_as_plus,
            } => {
                let digits: &[u8; 16] = if *upper {
                    b"0123456789ABCDEF"
                } else {
                    b"0123456789abcdef"
                };
                let mut out = Vec::with_capacity(input.len());
                for &b in input {
                    if keep.get(usize::from(b)).copied().unwrap_or(false) {
                        out.push(b);
                    } else if b == b' ' && *space_as_plus {
                        out.push(b'+');
                    } else {
                        out.push(b'%');
                        out.push(digits[usize::from(b >> 4)]);
                        out.push(digits[usize::from(b & 0x0f)]);
                    }
                }
                out
            }
            Encoder::Json(j) => json_escape(input, j),
        }
    }
}

fn push_u_escape(out: &mut Vec<u8>, unit: u16, upper: bool) {
    let s = if upper {
        format!("\\u{unit:04X}")
    } else {
        format!("\\u{unit:04x}")
    };
    out.extend_from_slice(s.as_bytes());
}

fn json_escape(input: &[u8], j: &JsonEscapeSpec) -> Vec<u8> {
    let text = String::from_utf8_lossy(input);
    let mut out = Vec::with_capacity(input.len());
    for c in text.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '/' if j.escape_slash => out.extend_from_slice(b"\\/"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '<' | '>' | '&' | '\'' if j.escape_html => {
                push_u_escape(&mut out, c as u16, j.upper);
            }
            c if (c as u32) < 0x20 => push_u_escape(&mut out, c as u16, j.upper),
            c if !c.is_ascii() && j.ascii_only => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    push_u_escape(&mut out, *unit, j.upper);
                }
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names<'a>(
        vars: &'a [&'a HashMap<String, VarId>],
        enc: &'a HashMap<String, usize>,
    ) -> Names<'a> {
        Names {
            vars,
            encoders: Rc::new(enc.clone()),
            honeytokens: &[],
            flows: None,
            params: None,
            allow_req: true,
            allow_body_len: true,
            allow_input: false,
        }
    }

    #[test]
    fn raw_parsing() {
        let r = parse_raw(b"a$$b${ x }c$d$").expect("parse");
        assert_eq!(
            r,
            vec![
                RawSeg::Lit(b"a$b".to_vec()),
                RawSeg::Expr("x".into(), 4),
                RawSeg::Lit(b"c$d$".to_vec())
            ]
        );
        assert!(parse_raw(b"${unterminated").is_err());
        assert_eq!(
            parse_raw(&escape_template(b"$${x}")).expect("parse"),
            vec![RawSeg::Lit(b"$${x}".to_vec())]
        );
    }

    #[test]
    fn source_resolution() {
        let mut v = HashMap::new();
        v.insert("date".to_owned(), 3usize);
        let enc: HashMap<String, usize> = [("html".to_owned(), 0usize)].into_iter().collect();
        let scopes = [&v];
        let n = names(&scopes, &enc);
        assert_eq!(resolve_source("date", &n), Ok(Source::Var(3)));
        assert!(resolve_source("nope", &n).is_err());
        assert_eq!(
            resolve_source("req.cookie.ASP.NET_SessionId", &n),
            Ok(Source::Req(ReqPart::Cookie(b"ASP.NET_SessionId".to_vec())))
        );
        assert_eq!(
            resolve_source("req.header.User-Agent", &n),
            Ok(Source::Req(ReqPart::Header(b"user-agent".to_vec())))
        );
        assert!(resolve_source("param.x", &n).is_err());
        let e = parse_expr("req.path | html | truncate:4", &n).expect("expr");
        assert_eq!(e.filters, vec![Filter::Encoder(0), Filter::Truncate(4)]);
        assert!(parse_expr("req.path | nosuch", &n).is_err());
    }

    #[test]
    fn encoders() {
        let b = Encoder::builtins();
        assert_eq!(
            b[0].encode(b"<a href='x'>&"),
            b"&lt;a href=&#39;x&#39;&gt;&amp;"
        );
        assert_eq!(b[1].encode(b"a b/\xff~"), b"a%20b%2F%FF~");
        assert_eq!(b[2].encode(b"\"\\\n\x01/"), b"\\\"\\\\\\n\\u0001/");
        let j = Encoder::Json(JsonEscapeSpec {
            ascii_only: true,
            escape_slash: true,
            upper: true,
            escape_html: true,
        });
        assert_eq!(j.encode("é/<".as_bytes()), b"\\u00E9\\/\\u003C");
        let e = Encoder::compile(&EncoderSpec {
            escape: Some([("<".to_owned(), "&#60;".to_owned())].into_iter().collect()),
            ..Default::default()
        })
        .expect("compile");
        assert_eq!(e.encode(b"<>"), b"&#60;>");
        assert!(Encoder::compile(&EncoderSpec::default()).is_err());
    }
}
