//! Validation and compilation of parsed specs into the resolved model.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::time::Duration;

use bytes::Bytes;
use indexmap::IndexMap;
use time::UtcOffset;
use time::macros::format_description;

use crate::coding::Coding;
use crate::cond::{BytesMatcher, CondNames, PathPattern, compile_cond};
use crate::error::{Diagnostic, Location, Severity};
use crate::generators::{
    Gen, GeneratorRegistry, MAX_RANDOM_LEN, NumberFormat, RandomGen, TimeFormat, TimeSource,
    TimeUnit, alphabet_chars, parse_pattern, parse_rfc3339_nanos,
};
use crate::lit::TemplateSource;
use crate::model::{
    CompiledAction, CompiledBody, CompiledCredential, CompiledFlow, CompiledInterim, CompiledLayer,
    CompiledPack, CompiledProfile, CompiledResponse, CompiledRoute, CompiledScheme, CompiledSeeded,
    CompiledState, CompiledTransition, CompiledVar, CompiledWrap, Distribution, FactRef,
    FramingTemplate, HeaderTemplate, HoneytokenDecl, HttpTemplate, Limits, RouteKey, walk_headers,
    walk_response,
};
use crate::plan::{ConnectionDisposition, LineEnding};
use crate::spec::{
    ActionSpec, AuthSchemeSpec, BodySpec, ConditionSpec, ConnectionSpec, DigestQopSpec,
    DistributionSpec, FieldSourceSpec, FlowSpec, FlowVarSpec, FramingSpec, HeaderSpec,
    InterimFileSpec, InterimPhaseSpec, InterimSpec, LineEndingSpec, MatchSpec, PROFILE_FORMAT,
    PackSpec, ProfileSpec, RandomSpec, ResponseSpec, RouteFileSpec, TimeFormatSpec, TimeSourceSpec,
    ValueScope, VariableSpec,
};
use crate::state::FlowValue;
use crate::template::{
    BUILTIN_ENCODERS, Encoder, FactPath, FlowNames, Names, ReqPart, Seg, Source, Template, VarId,
    compile_bytes, parse_expr, resolve_filter,
};

/// A parsed vuln pack.
#[derive(Clone, Debug)]
pub(crate) struct PackInput {
    /// `vuln-packs/<id>`.
    pub dir: String,
    pub spec: PackSpec,
    pub routes: Vec<(String, RouteFileSpec)>,
    pub flows: Vec<(String, FlowSpec)>,
}

/// Everything the compiler reads.
pub(crate) struct CompileInput<'a> {
    pub profile: &'a ProfileSpec,
    pub profile_file: &'a str,
    pub routes: &'a [(String, RouteFileSpec)],
    /// `interim/*.yaml`.
    pub interims: &'a [(String, InterimFileSpec)],
    pub flows: &'a [(String, FlowSpec)],
    pub packs: &'a [PackInput],
    pub blobs: &'a BTreeMap<String, Bytes>,
    pub handlers: &'a BTreeSet<String>,
    pub registry: &'a GeneratorRegistry,
    pub regex_limit: usize,
}

#[derive(Default)]
struct Diags(Vec<Diagnostic>);

impl Diags {
    fn err(&mut self, location: Location, message: impl Into<String>) {
        self.0.push(Diagnostic {
            severity: Severity::Error,
            location,
            message: message.into(),
        });
    }

    fn warn(&mut self, location: Location, message: impl Into<String>) {
        self.0.push(Diagnostic {
            severity: Severity::Warning,
            location,
            message: message.into(),
        });
    }

    fn has_errors(&self) -> bool {
        self.0.iter().any(|d| d.severity == Severity::Error)
    }
}

/// `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`.
pub(crate) fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// `[A-Za-z_][A-Za-z0-9_-]{0,127}` (no dots: dots separate namespaces in templates).
fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Visibility of names for one owner (profile or pack).
struct View<'a> {
    vars: Vec<&'a HashMap<String, VarId>>,
    hts: Vec<&'a HashMap<String, usize>>,
    flows: Option<&'a HashMap<String, FlowNames>>,
    /// Variables may read the request (`req.*`, `param.*`, `auth.*`).
    allow_req: bool,
    /// Variables may read text inputs (`in.*`).
    allow_input: bool,
}

struct Ctx<'a> {
    registry: &'a GeneratorRegistry,
    blobs: &'a BTreeMap<String, Bytes>,
    handlers: &'a BTreeSet<String>,
    regex_limit: usize,
    encoders: Rc<HashMap<String, usize>>,
    extractors: HashMap<String, usize>,
    diags: Diags,
    vars: Vec<Option<CompiledVar>>,
    blobs_used: BTreeSet<String>,
    handlers_used: BTreeSet<String>,
}

/// Flow names visible from a document.
type FlowView = HashMap<String, FlowNames>;
/// Variable names of one scope.
type VarScope = HashMap<String, VarId>;
/// Honeytoken names of one scope.
type HtScope = HashMap<String, usize>;

fn compile_template(src: &TemplateSource, names: &Names<'_>) -> Result<Template, String> {
    match src {
        TemplateSource::Text(s) => compile_bytes(s.as_bytes(), names),
        TemplateSource::Bytes(b) => Ok(Template::literal(b.clone())),
        TemplateSource::Parts(parts) => {
            let mut segs: Vec<Seg> = Vec::new();
            for p in parts {
                segs.extend(compile_template(p, names)?.segs);
            }
            Ok(Template { segs })
        }
    }
}

fn compile_time_format(f: &TimeFormatSpec) -> Result<TimeFormat, String> {
    Ok(match f {
        TimeFormatSpec::HttpDate => TimeFormat::HttpDate,
        TimeFormatSpec::Rfc850 => TimeFormat::Rfc850,
        TimeFormatSpec::Asctime => TimeFormat::Asctime,
        TimeFormatSpec::Rfc3339 => TimeFormat::Rfc3339,
        TimeFormatSpec::Unix(u) => {
            TimeFormat::Unix(TimeUnit(u.unit), NumberFormat::from(&u.number))
        }
        TimeFormatSpec::Filetime(n) => TimeFormat::Filetime(NumberFormat::from(n)),
        TimeFormatSpec::Pattern(p) => TimeFormat::Pattern(
            parse_pattern(&p.format).map_err(|e| format!("invalid time pattern: {e}"))?,
            UtcOffset::from_whole_seconds(p.utc_offset_secs)
                .map_err(|e| format!("invalid UTC offset: {e}"))?,
        ),
    })
}

fn compile_time_source(s: &TimeSourceSpec) -> Result<TimeSource, String> {
    Ok(match s {
        TimeSourceSpec::Fact(p) => TimeSource::Fact(FactPath::parse(p)?),
        TimeSourceSpec::Unix(n) => TimeSource::UnixNanos(i128::from(*n) * 1_000_000_000),
        TimeSourceSpec::Rfc3339(s) => TimeSource::UnixNanos(
            parse_rfc3339_nanos(s).ok_or_else(|| format!("invalid RFC 3339 time `{s}`"))?,
        ),
    })
}

fn compile_random(r: &RandomSpec) -> Result<RandomGen, String> {
    let check = |n: usize, what: &str| {
        if n == 0 || n > MAX_RANDOM_LEN {
            Err(format!("{what} must be between 1 and {MAX_RANDOM_LEN}"))
        } else {
            Ok(())
        }
    };
    Ok(match r {
        RandomSpec::Chars(c) => {
            check(c.length, "length")?;
            RandomGen::Chars {
                length: c.length,
                alphabet: alphabet_chars(&c.alphabet)?,
            }
        }
        RandomSpec::Guid(g) => RandomGen::Guid {
            upper: g.upper,
            braces: g.braces,
            compact: g.compact,
            version4: g.version4,
        },
        RandomSpec::Hex(h) => {
            check(h.bytes, "bytes")?;
            RandomGen::Hex {
                bytes: h.bytes,
                upper: h.upper,
            }
        }
        RandomSpec::Base64(b) => {
            check(b.bytes, "bytes")?;
            RandomGen::Base64 {
                bytes: b.bytes,
                url_safe: b.url_safe,
                pad: b.pad,
            }
        }
        RandomSpec::Integer(i) => {
            if i.min > i.max {
                return Err("`min` is greater than `max`".into());
            }
            RandomGen::Integer {
                min: i.min,
                max: i.max,
                number: NumberFormat::from(&i.number),
            }
        }
        RandomSpec::OneOf(o) => {
            if o.values.is_empty() || o.values.len() > MAX_RANDOM_LEN {
                return Err(format!(
                    "`one_of` lists between 1 and {MAX_RANDOM_LEN} values"
                ));
            }
            if o.values.iter().any(|v| v.0.len() > MAX_RANDOM_LEN) {
                return Err(format!(
                    "a `one_of` value is at most {MAX_RANDOM_LEN} bytes"
                ));
            }
            if !o.weights.is_empty() && o.weights.len() != o.values.len() {
                return Err("`weights` has one weight per value".into());
            }
            let mut cumulative = Vec::with_capacity(o.values.len());
            let mut total = 0u64;
            for i in 0..o.values.len() {
                let w = if o.weights.is_empty() {
                    1
                } else {
                    o.weights.get(i).copied().unwrap_or(0)
                };
                total = total.saturating_add(u64::from(w));
                cumulative.push(total);
            }
            if total == 0 {
                return Err("`weights` sum to more than zero".into());
            }
            RandomGen::OneOf {
                values: o.values.iter().map(|v| v.0.clone()).collect(),
                cumulative,
            }
        }
        RandomSpec::CharsRange(c) => {
            range(c.min_length, c.max_length)?;
            RandomGen::CharsRange {
                min: c.min_length,
                max: c.max_length,
                alphabet: alphabet_chars(&c.alphabet)?,
            }
        }
        RandomSpec::Bytes(b) => {
            range(b.min_length, b.max_length)?;
            RandomGen::Bytes {
                min: b.min_length,
                max: b.max_length,
                encoding: b.encoding,
            }
        }
    })
}

/// A length range of a random generator: `min ≤ max`, `1 ≤ max ≤ MAX_RANDOM_LEN`.
fn range(min: usize, max: usize) -> Result<(), String> {
    if max == 0 || max > MAX_RANDOM_LEN {
        return Err(format!(
            "`max_length` must be between 1 and {MAX_RANDOM_LEN}"
        ));
    }
    if min > max {
        return Err("`min_length` is greater than `max_length`".into());
    }
    Ok(())
}

fn deps_of(generator: &Gen) -> Vec<VarId> {
    let mut d = Vec::new();
    generator.walk(&mut |s| {
        if let Source::Var(id) = s {
            d.push(*id);
        }
    });
    d.sort_unstable();
    d.dedup();
    d
}

impl<'a> Ctx<'a> {
    fn names<'v>(
        &self,
        view: &'v View<'v>,
        params: Option<&'v [String]>,
        allow_req: bool,
        allow_body_len: bool,
    ) -> Names<'v> {
        Names {
            vars: &view.vars,
            encoders: Rc::clone(&self.encoders),
            honeytokens: &view.hts,
            flows: view.flows,
            params,
            allow_req,
            allow_body_len,
            allow_input: view.allow_input,
        }
    }

    fn compile_gen(
        &self,
        spec: &VariableSpec,
        names: &Names<'_>,
    ) -> Result<(Gen, ValueScope), String> {
        let set = [
            spec.literal.is_some(),
            spec.fact.is_some(),
            spec.template.is_some(),
            spec.clock.is_some(),
            spec.file_time.is_some(),
            spec.uptime.is_some(),
            spec.random.is_some(),
            spec.counter.is_some(),
            spec.reflect.is_some(),
            spec.digest.is_some(),
            spec.ext.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if set != 1 {
            return Err(format!(
                "a variable sets exactly one generator (literal, fact, template, clock, file_time, uptime, random, counter, reflect, digest, ext); found {set}"
            ));
        }
        let scope = spec.scope;
        if let Some(l) = &spec.literal {
            return Ok((Gen::Literal(l.0.clone()), scope));
        }
        if let Some(f) = &spec.fact {
            return Ok((Gen::Fact(FactPath::parse(f)?), scope));
        }
        if let Some(t) = &spec.template {
            return Ok((Gen::Template(compile_template(t, names)?), scope));
        }
        if let Some(c) = &spec.clock {
            return Ok((
                Gen::Clock {
                    format: compile_time_format(&c.format)?,
                    offset_secs: c.offset_secs,
                },
                scope,
            ));
        }
        if let Some(f) = &spec.file_time {
            return Ok((
                Gen::FileTime {
                    from: compile_time_source(&f.from)?,
                    format: compile_time_format(&f.format)?,
                },
                scope,
            ));
        }
        if let Some(u) = &spec.uptime {
            return Ok((
                Gen::Uptime {
                    boot: compile_time_source(&u.boot)?,
                    unit: TimeUnit(u.unit),
                    number: NumberFormat::from(&u.number),
                },
                scope,
            ));
        }
        if let Some(r) = &spec.random {
            return Ok((Gen::Random(compile_random(r)?), scope));
        }
        if let Some(c) = &spec.counter {
            if scope != ValueScope::Request {
                return Err("a counter takes its scope from `counter.scope`, not `scope`".into());
            }
            if c.scope == ValueScope::Request {
                return Err("a counter's scope must be session, actor or decoy".into());
            }
            return Ok((
                Gen::Counter {
                    start: c.start,
                    step: c.step,
                    number: NumberFormat::from(&c.number),
                },
                c.scope,
            ));
        }
        if let Some(r) = &spec.reflect {
            let mut expr = parse_expr(&r.part, names)?;
            if !expr.filters.is_empty() {
                return Err("`reflect.part` takes no filters; use `encode`".into());
            }
            for e in &r.encode {
                expr.filters.push(resolve_filter(e, names)?);
            }
            let only = match &r.only {
                Some(p) => Some(
                    regex::bytes::RegexBuilder::new(&format!("\\A(?:{p})\\z"))
                        .size_limit(self.regex_limit)
                        .dfa_size_limit(self.regex_limit)
                        .build()
                        .map_err(|e| format!("invalid `reflect.only`: {e}"))?,
                ),
                None => None,
            };
            let otherwise = match &r.otherwise {
                Some(t) => Some(compile_template(t, names)?),
                None => None,
            };
            return Ok((
                Gen::Reflect {
                    expr,
                    max_len: r.max_len,
                    default: r.default.0.clone(),
                    only,
                    otherwise,
                },
                scope,
            ));
        }
        if let Some(d) = &spec.digest {
            return Ok((
                Gen::Digest {
                    algorithm: d.algorithm,
                    of: compile_template(&d.of, names)?,
                    encoding: d.encoding,
                    truncate: d.truncate,
                },
                scope,
            ));
        }
        if let Some(x) = &spec.ext {
            let generator = self.registry.build(&x.kind, &x.params)?;
            return Ok((
                Gen::Ext {
                    kind: x.kind.clone(),
                    generator,
                },
                scope,
            ));
        }
        Err("no generator".into())
    }

    /// Allocates ids for a level of variables.
    fn declare_vars(
        &mut self,
        defs: &IndexMap<String, VariableSpec>,
        loc: &Location,
    ) -> HashMap<String, VarId> {
        let mut map = HashMap::new();
        for name in defs.keys() {
            if !valid_name(name) {
                self.diags
                    .err(loc.child(name), format!("invalid variable name `{name}`"));
                continue;
            }
            map.insert(name.clone(), self.vars.len());
            self.vars.push(None);
        }
        map
    }

    /// Compiles a level of variables declared by [`Self::declare_vars`].
    fn compile_vars(
        &mut self,
        defs: &IndexMap<String, VariableSpec>,
        ids: &HashMap<String, VarId>,
        view: &View<'_>,
        owner: &str,
        params: Option<&[String]>,
        loc: &Location,
    ) {
        for (name, spec) in defs {
            let Some(&id) = ids.get(name) else { continue };
            let vloc = loc.child(name);
            let names = self.names(view, params, view.allow_req, false);
            match self.compile_gen(spec, &names) {
                Ok((generator, scope)) => {
                    let deps = deps_of(&generator);
                    if let Some(slot) = self.vars.get_mut(id) {
                        *slot = Some(CompiledVar {
                            name: name.clone(),
                            owner: owner.to_owned(),
                            generator,
                            scope,
                            deps,
                            location: vloc,
                            reference: spec.reference.as_ref().map(|b| b.0.clone()),
                        });
                    }
                }
                Err(m) => self.diags.err(vloc, m),
            }
        }
    }

    fn compile_body(
        &mut self,
        spec: &BodySpec,
        names: &Names<'_>,
        seeded: Option<(usize, &HashMap<String, usize>)>,
        loc: &Location,
    ) -> Option<CompiledBody> {
        let mut body = self.compile_body_source(spec, names, seeded, loc)?;
        if let Some(slice) = &spec.range {
            if slice.header.0.is_empty() || slice.unit.is_empty() || spec.encode.is_some() {
                self.diags.err(
                    loc.child("range"),
                    "`range` needs a header and a unit, and a body that is not content-coded",
                );
                return None;
            }
            body = CompiledBody::Sliced {
                inner: Box::new(body),
                header: slice.header.0.to_ascii_lowercase(),
                unit: slice.unit.clone(),
            };
        }
        let Some(enc) = &spec.encode else {
            return Some(body);
        };
        let coding = match Coding::compile(enc) {
            Ok(c) => c,
            Err(m) => {
                self.diags.err(loc.child("encode"), m);
                return None;
            }
        };
        Some(match body {
            // Constant bodies are coded once here.
            CompiledBody::Static(b) => CompiledBody::Static(Bytes::from(coding.encode(&b))),
            CompiledBody::Empty => CompiledBody::Static(Bytes::from(coding.encode(&[]))),
            other => CompiledBody::Encoded {
                inner: Box::new(other),
                coding,
            },
        })
    }

    fn compile_body_source(
        &mut self,
        spec: &BodySpec,
        names: &Names<'_>,
        seeded: Option<(usize, &HashMap<String, usize>)>,
        loc: &Location,
    ) -> Option<CompiledBody> {
        let set = [
            spec.blob.is_some(),
            spec.text.is_some(),
            spec.literal.is_some(),
            spec.seeded.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if set != 1 {
            self.diags.err(
                loc.clone(),
                "a body sets exactly one of `blob`, `text`, `literal`, `seeded`",
            );
            return None;
        }
        if spec.blob.is_none() && (spec.interpolate || !spec.splices.is_empty()) {
            self.diags.err(
                loc.clone(),
                "`interpolate` and `splices` apply to `blob` bodies only",
            );
            return None;
        }
        if let Some(sha) = &spec.blob {
            if !is_sha256_hex(sha) {
                self.diags.err(
                    loc.child("blob"),
                    "a blob reference is 64 lower-case hexadecimal digits",
                );
                return None;
            }
            let Some(bytes) = self.blobs.get(sha) else {
                self.diags
                    .err(loc.child("blob"), format!("blob {sha} is not in blobs/"));
                return None;
            };
            self.blobs_used.insert(sha.clone());
            if spec.interpolate && !spec.splices.is_empty() {
                self.diags
                    .err(loc.clone(), "`interpolate` and `splices` are exclusive");
                return None;
            }
            if spec.interpolate {
                return match compile_bytes(bytes, names) {
                    Ok(t) => Some(CompiledBody::Template(t)),
                    Err(m) => {
                        self.diags.err(loc.child("blob"), m);
                        None
                    }
                };
            }
            if spec.splices.is_empty() {
                return Some(CompiledBody::Static(bytes.clone()));
            }
            let mut out = Vec::new();
            let mut end = 0usize;
            for (i, s) in spec.splices.iter().enumerate() {
                let sloc = loc.child("splices").index(i);
                let Some(stop) = s.at.checked_add(s.len) else {
                    self.diags.err(sloc, "splice overflows");
                    return None;
                };
                if s.at < end || stop > bytes.len() {
                    self.diags.err(
                        sloc,
                        "splices must be sorted, non-overlapping and inside the blob",
                    );
                    return None;
                }
                end = stop;
                match compile_template(&s.value, names) {
                    Ok(t) => out.push((s.at, s.len, t)),
                    Err(m) => {
                        self.diags.err(sloc.child("value"), m);
                        return None;
                    }
                }
            }
            return Some(CompiledBody::Spliced {
                base: bytes.clone(),
                splices: out,
            });
        }
        if let Some(t) = &spec.text {
            return match compile_template(t, names) {
                Ok(t) => Some(CompiledBody::Template(t)),
                Err(m) => {
                    self.diags.err(loc.child("text"), m);
                    None
                }
            };
        }
        if let Some(l) = &spec.literal {
            return Some(CompiledBody::Static(Bytes::from(l.0.clone())));
        }
        if let Some(id) = &spec.seeded {
            let Some((pack, map)) = seeded else {
                self.diags.err(
                    loc.child("seeded"),
                    "`seeded` bodies are only available in vuln-pack routes",
                );
                return None;
            };
            return match map.get(id) {
                Some(&index) => Some(CompiledBody::Seeded { pack, index }),
                None => {
                    self.diags.err(
                        loc.child("seeded"),
                        format!("unknown seeded content `{id}`"),
                    );
                    None
                }
            };
        }
        None
    }

    fn compile_headers(
        &mut self,
        specs: &[HeaderSpec],
        names: &Names<'_>,
        loc: &Location,
    ) -> Vec<HeaderTemplate> {
        let mut out = Vec::new();
        for (i, h) in specs.iter().enumerate() {
            let hloc = loc.index(i);
            match h {
                HeaderSpec::Pair {
                    name,
                    value,
                    separator,
                } => {
                    if name.0.iter().any(|&b| b == b'\r' || b == b'\n') {
                        self.diags
                            .err(hloc.clone(), "header name contains a line break");
                    }
                    match compile_template(value, names) {
                        Ok(t) => out.push(HeaderTemplate::Pair {
                            name: name.0.clone(),
                            separator: separator
                                .as_ref()
                                .map_or_else(|| b": ".to_vec(), |s| s.0.clone()),
                            value: t,
                        }),
                        Err(m) => self.diags.err(hloc.child("value"), m),
                    }
                }
                HeaderSpec::Raw(t) => match compile_template(t, names) {
                    Ok(t) => out.push(HeaderTemplate::Raw(t)),
                    Err(m) => self.diags.err(hloc.child("raw"), m),
                },
            }
        }
        out
    }

    fn compile_response(
        &mut self,
        spec: &ResponseSpec,
        view: &View<'_>,
        params: Option<&[String]>,
        seeded: Option<(usize, &HashMap<String, usize>)>,
        loc: &Location,
    ) -> Option<(CompiledResponse, ConnectionDisposition)> {
        let connection = match &spec.connection {
            ConnectionSpec::KeepAlive => ConnectionDisposition::KeepAlive,
            ConnectionSpec::Close => ConnectionDisposition::Close,
            ConnectionSpec::Reset => ConnectionDisposition::Reset,
            ConnectionSpec::Hang(h) => ConnectionDisposition::Hang(Duration::from_millis(h.max_ms)),
        };
        let modes = usize::from(spec.status.is_some())
            + usize::from(spec.raw.is_some())
            + usize::from(spec.handler.is_some())
            + usize::from(spec.silent);
        if modes != 1 {
            self.diags.err(
                loc.clone(),
                "a response sets exactly one of `status`, `raw`, `handler`, `silent: true`",
            );
            return None;
        }
        let structured_extras = !spec.headers.is_empty()
            || spec.body.is_some()
            || spec.framing != FramingSpec::ContentLength
            || spec.line_ending != LineEndingSpec::Crlf
            || !spec.send_body;
        if spec.status.is_none() && structured_extras {
            self.diags.err(
                loc.clone(),
                "`headers`, `body`, `framing`, `line_ending`, `send_body` need `status`",
            );
            return None;
        }
        if spec.silent {
            return Some((CompiledResponse::Silent, connection));
        }
        if let Some(h) = &spec.handler {
            if !self.handlers.contains(&h.name) {
                self.diags.err(
                    loc.child("handler").child("name"),
                    format!("handler `{}` is not in handlers/", h.name),
                );
                return None;
            }
            self.handlers_used.insert(h.name.clone());
            return Some((
                CompiledResponse::Handler {
                    name: h.name.clone(),
                    config: h.config.clone(),
                },
                connection,
            ));
        }
        if let Some(raw) = &spec.raw {
            let names = self.names(view, params, true, false);
            return self
                .compile_body(raw, &names, seeded, &loc.child("raw"))
                .map(|b| (CompiledResponse::Raw(b), connection));
        }
        let status_src = spec.status.as_ref()?;
        let head_names = self.names(view, params, true, true);
        let status = match compile_template(status_src, &head_names) {
            Ok(t) => t,
            Err(m) => {
                self.diags.err(loc.child("status"), m);
                return None;
            }
        };
        let headers = self.compile_headers(&spec.headers, &head_names, &loc.child("headers"));
        let body_names = self.names(view, params, true, false);
        let body = match &spec.body {
            Some(b) => self.compile_body(b, &body_names, seeded, &loc.child("body"))?,
            None => CompiledBody::Empty,
        };
        let framing = match &spec.framing {
            FramingSpec::ContentLength => FramingTemplate::ContentLength,
            FramingSpec::CloseDelimited => {
                if !matches!(
                    connection,
                    ConnectionDisposition::Close | ConnectionDisposition::Reset
                ) {
                    self.diags.err(
                        loc.child("framing"),
                        "`close_delimited` needs `connection: close` or `reset`",
                    );
                }
                FramingTemplate::CloseDelimited
            }
            FramingSpec::None => FramingTemplate::None,
            FramingSpec::Chunked(c) => {
                if c.sizes.contains(&0) {
                    self.diags.err(
                        loc.child("framing").child("chunked").child("sizes"),
                        "chunk sizes are positive",
                    );
                }
                if c.width > 32 {
                    self.diags.err(
                        loc.child("framing").child("chunked").child("width"),
                        "width is at most 32",
                    );
                }
                let trailers = self.compile_headers(
                    &c.trailers,
                    &head_names,
                    &loc.child("framing").child("chunked").child("trailers"),
                );
                FramingTemplate::Chunked {
                    sizes: c.sizes.clone(),
                    rest: c.rest,
                    tail: c.tail.clone(),
                    upper: c.upper,
                    width: usize::from(c.width),
                    trailers,
                }
            }
        };
        Some((
            CompiledResponse::Http(HttpTemplate {
                status,
                headers,
                body,
                framing,
                line_ending: match spec.line_ending {
                    LineEndingSpec::Crlf => LineEnding::Crlf,
                    LineEndingSpec::Lf => LineEnding::Lf,
                },
                send_body: spec.send_body,
            }),
            connection,
        ))
    }

    fn compile_cond_at(
        &mut self,
        spec: &ConditionSpec,
        flows: &HashMap<String, FlowNames>,
        extractors: bool,
        params: Option<&[String]>,
        loc: &Location,
    ) -> Option<crate::cond::Cond> {
        let n = CondNames {
            flows,
            extractors: if extractors {
                Some(&self.extractors)
            } else {
                None
            },
            params,
            regex_limit: self.regex_limit,
        };
        match compile_cond(spec, &n) {
            Ok(c) => Some(c),
            Err((p, m)) => {
                let mut l = loc.clone();
                l.path.push_str(&p);
                self.diags.err(l, m);
                None
            }
        }
    }
}

/// Compiles a challenge–response scheme of a credential extractor.
fn compile_scheme(
    cx: &mut Ctx<'_>,
    spec: &AuthSchemeSpec,
    loc: &Location,
) -> Option<CompiledScheme> {
    let token = |s: &str| -> bool {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?={}".contains(&b))
    };
    match spec {
        AuthSchemeSpec::TokenExchange(t) => {
            let mut ok = true;
            if !token(&t.scheme) {
                cx.diags.err(
                    loc.child("token_exchange").child("scheme"),
                    "not an HTTP token",
                );
                ok = false;
            }
            if !token(&t.header) {
                cx.diags.err(
                    loc.child("token_exchange").child("header"),
                    "not a header name",
                );
                ok = false;
            }
            ok.then(|| CompiledScheme::TokenExchange {
                mechanism: t.mechanism,
                scheme: t.scheme.as_bytes().to_ascii_lowercase(),
                header: t.header.as_bytes().to_ascii_lowercase(),
                service: t.service.clone(),
            })
        }
        AuthSchemeSpec::Digest(d) => {
            let dl = loc.child("digest");
            let mut ok = true;
            if !token(&d.scheme) {
                cx.diags.err(dl.child("scheme"), "not an HTTP token");
                ok = false;
            }
            if !token(&d.header) {
                cx.diags.err(dl.child("header"), "not a header name");
                ok = false;
            }
            if d.algorithms.is_empty() {
                cx.diags
                    .err(dl.child("algorithms"), "at least one algorithm");
                ok = false;
            }
            if !(16..=64).contains(&d.nonce.bytes) {
                cx.diags
                    .err(dl.child("nonce").child("bytes"), "16 to 64 bytes");
                ok = false;
            }
            if d.nonce.lifetime_secs == 0 {
                cx.diags.err(
                    dl.child("nonce").child("lifetime_secs"),
                    "limits are positive",
                );
                ok = false;
            }
            // Persona facts and literals only: the realm is rendered once per decoy.
            let names = Names {
                vars: &[],
                encoders: Rc::clone(&cx.encoders),
                honeytokens: &[],
                flows: None,
                params: None,
                allow_req: false,
                allow_body_len: false,
                allow_input: false,
            };
            let realm = match compile_template(&d.realm, &names) {
                Ok(t) => Some(t),
                Err(m) => {
                    cx.diags.err(dl.child("realm"), m);
                    None
                }
            };
            let realm = realm?;
            if !collect_sources(|f| realm.walk(f))
                .iter()
                .all(|s| matches!(s, Source::Fact(_)))
            {
                cx.diags
                    .err(dl.child("realm"), "the realm may only read persona facts");
                ok = false;
            }
            let qop = d
                .qop
                .clone()
                .unwrap_or_else(|| vec![DigestQopSpec::None, DigestQopSpec::Auth]);
            if qop.is_empty() {
                cx.diags
                    .err(dl.child("qop"), "at least one quality of protection");
                ok = false;
            }
            if let Some(nc) = &d.nonce_count
                && !(1..=MAX_TRACKED_NONCES).contains(&nc.max_nonces)
            {
                cx.diags.err(
                    dl.child("nonce_count").child("max_nonces"),
                    format!("1 to {MAX_TRACKED_NONCES} nonces"),
                );
                ok = false;
            }
            ok.then(|| CompiledScheme::Digest {
                realm,
                scheme: d.scheme.as_bytes().to_ascii_lowercase(),
                header: d.header.as_bytes().to_ascii_lowercase(),
                algorithms: d.algorithms.clone(),
                nonce: d.nonce,
                service: d.service.clone(),
                qop,
                nonce_count: d.nonce_count,
            })
        }
        AuthSchemeSpec::External(e) => {
            if e.mechanism.as_deref().is_some_and(str::is_empty) {
                cx.diags.err(
                    loc.child("external").child("mechanism"),
                    "a mechanism name is not empty",
                );
                return None;
            }
            Some(CompiledScheme::External)
        }
    }
}

/// Whether a status line is an interim one: code 100 to 199, except 101 (which ends HTTP/1).
pub(crate) fn is_interim_status(line: &[u8]) -> bool {
    crate::plan::parse_status_code(line).is_some_and(|c| (100..=199).contains(&c) && c != 101)
}

/// Compiles one interim response of a route, in the route's scope.
fn compile_interim(
    cx: &mut Ctx<'_>,
    it: &InterimSpec,
    view: &View<'_>,
    params: Option<&[String]>,
    flows: &HashMap<String, FlowNames>,
    latency_names: &HashMap<String, usize>,
    l: &Location,
) -> Option<CompiledInterim> {
    let when = match &it.when {
        Some(w) => Some(cx.compile_cond_at(w, flows, true, params, &l.child("when"))?),
        None => None,
    };
    let on_head = it.before == InterimPhaseSpec::Body;
    if on_head && when.as_ref().is_some_and(|w| w.reads_body()) {
        cx.diags.err(
            l.child("when"),
            "an interim response sent before the body cannot test the body",
        );
        return None;
    }
    // No body: `body.length` has nothing to measure.
    let names = cx.names(view, params, true, false);
    let status = match compile_template(&it.status, &names) {
        Ok(t) => t,
        Err(m) => {
            cx.diags.err(l.child("status"), m);
            return None;
        }
    };
    if status.segs.iter().all(|s| matches!(s, Seg::Lit(_))) {
        let line: Vec<u8> = status
            .segs
            .iter()
            .flat_map(|s| match s {
                Seg::Lit(b) => b.clone(),
                Seg::Expr(_) => Vec::new(),
            })
            .collect();
        if !is_interim_status(&line) {
            cx.diags.err(
                l.child("status"),
                "an interim status line has a code from 100 to 199, other than 101",
            );
            return None;
        }
    }
    let headers = cx.compile_headers(&it.headers, &names, &l.child("headers"));
    let latency = match &it.latency {
        Some(n) => match latency_names.get(n) {
            Some(&i) => Some(i),
            None => {
                cx.diags
                    .err(l.child("latency"), format!("unknown latency class `{n}`"));
                return None;
            }
        },
        None => None,
    };
    Some(CompiledInterim {
        when,
        phase: it.before,
        status,
        headers,
        line_ending: match it.line_ending {
            LineEndingSpec::Crlf => LineEnding::Crlf,
            LineEndingSpec::Lf => LineEnding::Lf,
        },
        latency,
        stateful_vars: Vec::new(),
    })
}

/// Most nonces a Digest extractor tracks (`nonce_count.max_nonces`).
pub(crate) const MAX_TRACKED_NONCES: usize = 100_000;

fn compile_distribution(d: &DistributionSpec) -> Result<Distribution, String> {
    Ok(match d {
        DistributionSpec::Split(sp) => {
            let part = |d: &DistributionSpec, what: &str| -> Result<Distribution, String> {
                if matches!(d, DistributionSpec::Split(_)) {
                    return Err(format!("`{what}` of a split is not itself a split"));
                }
                compile_distribution(d).map_err(|e| format!("{what}: {e}"))
            };
            Distribution::Split {
                first: Box::new(part(&sp.first_byte, "first_byte")?),
                per_chunk: match &sp.per_chunk {
                    Some(d) => Some(Box::new(part(d, "per_chunk")?)),
                    None => None,
                },
                last: match &sp.last_byte {
                    Some(d) => Some(Box::new(part(d, "last_byte")?)),
                    None => None,
                },
            }
        }
        DistributionSpec::FixedUs(v) => Distribution::Fixed(*v),
        DistributionSpec::QuantilesUs(q) => {
            if q.is_empty() {
                return Err("quantiles are not empty".into());
            }
            if q.windows(2).any(|w| w[0] > w[1]) {
                return Err("quantiles are ascending".into());
            }
            Distribution::Quantiles(q.clone())
        }
        DistributionSpec::Histogram(h) => {
            if h.buckets.is_empty() {
                return Err("a histogram has buckets".into());
            }
            let mut prev = h.from_us;
            let mut total = 0u64;
            for b in &h.buckets {
                if b.upto_us <= prev {
                    return Err("bucket bounds are strictly ascending from `from_us`".into());
                }
                prev = b.upto_us;
                total = total.saturating_add(u64::from(b.weight));
            }
            if total == 0 {
                return Err("bucket weights sum to more than zero".into());
            }
            Distribution::Histogram {
                from: h.from_us,
                buckets: h.buckets.iter().map(|b| (b.upto_us, b.weight)).collect(),
                total,
            }
        }
    })
}

fn limits_from(spec: &crate::spec::LimitsSpec, diags: &mut Diags, loc: &Location) -> Limits {
    let d = Limits::default();
    let pick = |v: Option<usize>, def: usize, name: &str, diags: &mut Diags| match v {
        Some(0) => {
            diags.err(loc.child(name), "limits are positive");
            def
        }
        Some(v) => v,
        None => def,
    };
    Limits {
        max_inspect_body: pick(
            spec.max_inspect_body,
            d.max_inspect_body,
            "max_inspect_body",
            diags,
        ),
        max_render_bytes: pick(
            spec.max_render_bytes,
            d.max_render_bytes,
            "max_render_bytes",
            diags,
        ),
        max_reflect_bytes: pick(
            spec.max_reflect_bytes,
            d.max_reflect_bytes,
            "max_reflect_bytes",
            diags,
        ),
        max_fields: pick(spec.max_fields, d.max_fields, "max_fields", diags),
        max_headers: pick(spec.max_headers, d.max_headers, "max_headers", diags),
        max_eval_depth: match spec.max_eval_depth {
            Some(0) => {
                diags.err(loc.child("max_eval_depth"), "limits are positive");
                d.max_eval_depth
            }
            Some(v) => v,
            None => d.max_eval_depth,
        },
        max_near_misses: d.max_near_misses,
        // Zero retries is meaningful (fail on the first conflict).
        max_state_retries: spec.max_state_retries.unwrap_or(d.max_state_retries),
        max_auth_exchanges: pick(
            spec.max_auth_exchanges,
            d.max_auth_exchanges,
            "max_auth_exchanges",
            diags,
        ),
        max_auth_token_bytes: pick(
            spec.max_auth_token_bytes,
            d.max_auth_token_bytes,
            "max_auth_token_bytes",
            diags,
        ),
        max_handler_effects: pick(
            spec.max_handler_effects,
            d.max_handler_effects,
            "max_handler_effects",
            diags,
        ),
        max_handler_state_keys: pick(
            spec.max_handler_state_keys,
            d.max_handler_state_keys,
            "max_handler_state_keys",
            diags,
        ),
        max_handler_state_bytes: pick(
            spec.max_handler_state_bytes,
            d.max_handler_state_bytes,
            "max_handler_state_bytes",
            diags,
        ),
        max_session_held_bytes: pick(
            spec.max_session_held_bytes,
            d.max_session_held_bytes,
            "max_session_held_bytes",
            diags,
        ),
    }
}

/// Topological rank of variables (dependencies first), or the variable on a cycle.
fn topo_rank(vars: &[CompiledVar]) -> Result<Vec<usize>, usize> {
    let n = vars.len();
    let mut state = vec![0u8; n];
    let mut rank = vec![0usize; n];
    let mut next = 0usize;
    for start in 0..n {
        if state[start] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        state[start] = 1;
        while let Some(&mut (node, ref mut i)) = stack.last_mut() {
            let deps = &vars[node].deps;
            if *i < deps.len() {
                let d = deps[*i];
                *i += 1;
                match state.get(d).copied() {
                    Some(0) => {
                        state[d] = 1;
                        stack.push((d, 0));
                    }
                    Some(1) => return Err(d),
                    _ => {}
                }
            } else {
                state[node] = 2;
                rank[node] = next;
                next += 1;
                stack.pop();
            }
        }
    }
    Ok(rank)
}

fn closure(direct: &BTreeSet<VarId>, vars: &[CompiledVar]) -> BTreeSet<VarId> {
    let mut seen = BTreeSet::new();
    let mut work: Vec<VarId> = direct.iter().copied().collect();
    while let Some(v) = work.pop() {
        if !seen.insert(v) {
            continue;
        }
        if let Some(var) = vars.get(v) {
            work.extend(var.deps.iter().copied());
        }
    }
    seen
}

fn stateful_order(direct: &BTreeSet<VarId>, vars: &[CompiledVar], rank: &[usize]) -> Vec<VarId> {
    let mut v: Vec<VarId> = closure(direct, vars)
        .into_iter()
        .filter(|&id| vars.get(id).is_some_and(CompiledVar::stateful))
        .collect();
    v.sort_by_key(|&id| rank.get(id).copied().unwrap_or(0));
    v
}

fn source_uses_request(s: &Source) -> bool {
    matches!(
        s,
        Source::Req(_) | Source::Auth(_) | Source::Param(_) | Source::RequestCount(_)
    )
}

/// Most request forms one route lists.
const MAX_ROUTE_FORMS: usize = 1024;

/// True when the templates' variable closure reads the request.
fn uses_request(direct_sources: &[Source], vars: &[CompiledVar]) -> bool {
    if direct_sources.iter().any(source_uses_request) {
        return true;
    }
    let direct: BTreeSet<VarId> = direct_sources
        .iter()
        .filter_map(|s| match s {
            Source::Var(id) => Some(*id),
            _ => None,
        })
        .collect();
    closure(&direct, vars).into_iter().any(|id| {
        let mut hit = false;
        if let Some(v) = vars.get(id) {
            v.generator.walk(&mut |s| hit |= source_uses_request(s));
        }
        hit
    })
}

fn collect_sources(f: impl FnOnce(&mut dyn FnMut(&Source))) -> Vec<Source> {
    let mut v = Vec::new();
    f(&mut |s: &Source| v.push(s.clone()));
    v
}

fn var_refs(sources: &[Source]) -> BTreeSet<VarId> {
    sources
        .iter()
        .filter_map(|s| match s {
            Source::Var(id) => Some(*id),
            _ => None,
        })
        .collect()
}

fn compile_encoders(
    cx: &mut Ctx<'_>,
    specs: &IndexMap<String, crate::spec::EncoderSpec>,
    loc: &Location,
) -> Vec<Encoder> {
    let mut encoders = Encoder::builtins();
    let mut names: HashMap<String, usize> = BUILTIN_ENCODERS
        .iter()
        .enumerate()
        .map(|(i, n)| ((*n).to_owned(), i))
        .collect();
    for (name, spec) in specs {
        let l = loc.child(name);
        if !valid_name(name) {
            cx.diags.err(l, format!("invalid encoder name `{name}`"));
            continue;
        }
        if names.contains_key(name)
            || [
                "upper",
                "lower",
                "hex",
                "base64",
                "base64url",
                "trim",
                "truncate",
            ]
            .contains(&name.as_str())
        {
            cx.diags
                .err(l, format!("encoder `{name}` shadows a built-in filter"));
            continue;
        }
        match Encoder::compile(spec) {
            Ok(e) => {
                names.insert(name.clone(), encoders.len());
                encoders.push(e);
            }
            Err(m) => cx.diags.err(l, m),
        }
    }
    cx.encoders = Rc::new(names);
    encoders
}

/// Compiled standalone text templates.
pub(crate) struct CompiledTexts {
    pub vars: Vec<CompiledVar>,
    pub encoders: Vec<Encoder>,
    pub texts: IndexMap<String, (Template, Vec<VarId>)>,
}

/// Compiles standalone text templates (no request, inputs as `in.*`).
pub(crate) fn compile_texts(
    spec: &crate::spec::TextTemplatesSpec,
    registry: &GeneratorRegistry,
    file: &str,
) -> Result<CompiledTexts, Vec<Diagnostic>> {
    let blobs = BTreeMap::new();
    let handlers = BTreeSet::new();
    let mut cx = Ctx {
        registry,
        blobs: &blobs,
        handlers: &handlers,
        regex_limit: 1 << 20,
        encoders: Rc::new(HashMap::new()),
        extractors: HashMap::new(),
        diags: Diags::default(),
        vars: Vec::new(),
        blobs_used: BTreeSet::new(),
        handlers_used: BTreeSet::new(),
    };
    let root = Location::new(file, "");
    let encoders = compile_encoders(&mut cx, &spec.encoders, &root.child("encoders"));
    let ids = cx.declare_vars(&spec.variables, &root.child("variables"));
    let no_hts = HashMap::new();
    let view = View {
        vars: vec![&ids],
        hts: vec![&no_hts],
        flows: None,
        allow_req: false,
        allow_input: true,
    };
    cx.compile_vars(
        &spec.variables,
        &ids,
        &view,
        "text",
        None,
        &root.child("variables"),
    );
    let mut raw = IndexMap::new();
    for (name, t) in &spec.templates {
        let l = root.child("templates").child(name);
        if !valid_id(name) {
            cx.diags.err(l, format!("invalid template name `{name}`"));
            continue;
        }
        let names = cx.names(&view, None, false, false);
        match compile_template(t, &names) {
            Ok(t) => {
                raw.insert(name.clone(), t);
            }
            Err(m) => cx.diags.err(l, m),
        }
    }
    if cx.diags.has_errors() {
        return Err(cx.diags.0);
    }
    let vars: Vec<CompiledVar> = cx.vars.drain(..).flatten().collect();
    let rank = match topo_rank(&vars) {
        Ok(r) => r,
        Err(v) => {
            let (loc, name) = vars
                .get(v)
                .map(|x| (x.location.clone(), x.name.clone()))
                .unwrap_or_default();
            cx.diags.err(
                loc,
                format!("variable `{name}` is part of a reference cycle"),
            );
            return Err(cx.diags.0);
        }
    };
    let texts = raw
        .into_iter()
        .map(|(name, t)| {
            let sources = collect_sources(|f| t.walk(f));
            let sv = stateful_order(&var_refs(&sources), &vars, &rank);
            (name, (t, sv))
        })
        .collect();
    Ok(CompiledTexts {
        vars,
        encoders,
        texts,
    })
}

/// Compiles a bundle. Returns the model and warnings, or every diagnostic.
pub(crate) fn compile(
    input: &CompileInput<'_>,
) -> Result<(CompiledProfile, Vec<Diagnostic>), Vec<Diagnostic>> {
    let p = input.profile;
    let pf = input.profile_file;
    let root = Location::new(pf, "");
    let mut cx = Ctx {
        registry: input.registry,
        blobs: input.blobs,
        handlers: input.handlers,
        regex_limit: input.regex_limit,
        encoders: Rc::new(HashMap::new()),
        extractors: HashMap::new(),
        diags: Diags::default(),
        vars: Vec::new(),
        blobs_used: BTreeSet::new(),
        handlers_used: BTreeSet::new(),
    };

    // --- Header -------------------------------------------------------------------------------
    if p.format != PROFILE_FORMAT {
        cx.diags.err(
            root.child("format"),
            format!(
                "unsupported format `{}` (expected `{PROFILE_FORMAT}`)",
                p.format
            ),
        );
    }
    if !valid_id(&p.id) {
        cx.diags
            .err(root.child("id"), format!("invalid profile id `{}`", p.id));
    }
    if p.product.build.is_empty() {
        cx.diags
            .err(root.child("product").child("build"), "build is required");
    }
    if time::Date::parse(
        &p.source.captured,
        format_description!("[year]-[month]-[day]"),
    )
    .is_err()
    {
        cx.diags.err(
            root.child("source").child("captured"),
            format!("`{}` is not a YYYY-MM-DD date", p.source.captured),
        );
    }
    for (name, v) in [
        ("tool_parity", p.fidelity_gate.tool_parity),
        ("byte_parity", p.fidelity_gate.byte_parity),
    ] {
        if !(0.0..=1.0).contains(&v) {
            cx.diags.err(
                root.child("fidelity_gate").child(name),
                "a parity is between 0 and 1",
            );
        }
    }
    if let Some(m) = &p.fidelity_gate.measured {
        let at = root.child("fidelity_gate").child("measured");
        if time::OffsetDateTime::parse(&m.at, &time::format_description::well_known::Rfc3339)
            .is_err()
        {
            cx.diags.err(
                at.child("at"),
                format!("`{}` is not an RFC 3339 time", m.at),
            );
        }
        if m.content_sha256.len() != 64 || !m.content_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            cx.diags
                .err(at.child("content_sha256"), "not a SHA-256 in hex");
        }
        for (check, record) in &m.checks {
            if record.value.is_some_and(|v| !v.is_finite() || v < 0.0) {
                cx.diags.err(
                    at.child("checks").child(check.name()).child("value"),
                    "a measured value is a number of at least 0",
                );
            }
        }
    }
    for (i, s) in p.surfaces.iter().enumerate() {
        if s.ports.is_empty() || s.proto.is_empty() {
            cx.diags.err(
                root.child("surfaces").index(i),
                "a surface has a protocol and at least one port",
            );
        }
    }
    let limits = limits_from(&p.limits, &mut cx.diags, &root.child("limits"));

    // --- Encoders -----------------------------------------------------------------------------
    let encoders = compile_encoders(&mut cx, &p.encoders, &root.child("encoders"));

    // --- Latency ------------------------------------------------------------------------------
    let mut latency = Vec::new();
    let mut latency_names: HashMap<String, usize> = HashMap::new();
    for (name, d) in &p.latency.classes {
        let l = root.child("latency").child("classes").child(name);
        if !valid_id(name) {
            cx.diags.err(l, format!("invalid latency class `{name}`"));
            continue;
        }
        match compile_distribution(d) {
            Ok(d) => {
                latency_names.insert(name.clone(), latency.len());
                latency.push(d);
            }
            Err(m) => cx.diags.err(l, m),
        }
    }
    let default_latency = match &p.latency.default {
        Some(d) => match latency_names.get(d) {
            Some(&i) => Some(i),
            None => {
                cx.diags.err(
                    root.child("latency").child("default"),
                    format!("unknown latency class `{d}`"),
                );
                None
            }
        },
        None => None,
    };

    // --- Packs: identity ---------------------------------------------------------------------
    let mut pack_index: HashMap<String, usize> = HashMap::new();
    for (pi, pk) in input.packs.iter().enumerate() {
        let l = Location::new(format!("{}/pack.yaml", pk.dir), "");
        let dir_id = pk.dir.rsplit('/').next().unwrap_or_default();
        if !valid_id(&pk.spec.id) {
            cx.diags
                .err(l.child("id"), format!("invalid pack id `{}`", pk.spec.id));
        }
        if pk.spec.id != dir_id {
            cx.diags.err(
                l.child("id"),
                format!(
                    "pack id `{}` differs from its directory `{dir_id}`",
                    pk.spec.id
                ),
            );
        }
        if pk.spec.affected_builds.is_empty() {
            cx.diags.err(
                l.child("affected_builds"),
                "a pack lists the builds it affects",
            );
        }
        if pk.spec.title.is_empty() {
            cx.diags.err(l.child("title"), "a pack has a title");
        }
        if !valid_id(&pk.spec.signature.id) {
            cx.diags
                .err(l.child("signature").child("id"), "invalid signature id");
        }
        pack_index.insert(pk.spec.id.clone(), pi);
    }

    // --- Flows: names --------------------------------------------------------------------------
    let mut flow_specs: Vec<(String, &FlowSpec, Option<usize>)> = Vec::new();
    for (file, f) in input.flows {
        flow_specs.push((file.clone(), f, None));
    }
    for (pi, pk) in input.packs.iter().enumerate() {
        for (file, f) in &pk.flows {
            flow_specs.push((file.clone(), f, Some(pi)));
        }
    }
    let mut all_flow_names: HashMap<String, FlowNames> = HashMap::new();
    let mut flow_owner: Vec<Option<usize>> = Vec::new();
    for (idx, (file, f, owner)) in flow_specs.iter().enumerate() {
        let l = Location::new(file.as_str(), "");
        if !valid_id(&f.id) {
            cx.diags
                .err(l.child("id"), format!("invalid flow id `{}`", f.id));
        }
        if all_flow_names.contains_key(&f.id) {
            cx.diags
                .err(l.child("id"), format!("duplicate flow id `{}`", f.id));
        }
        all_flow_names.insert(
            f.id.clone(),
            FlowNames {
                index: idx,
                states: f.states.keys().cloned().collect(),
                vars: f.vars.keys().cloned().collect(),
            },
        );
        flow_owner.push(*owner);
    }
    let flow_view = |pack: Option<usize>| -> HashMap<String, FlowNames> {
        all_flow_names
            .iter()
            .filter(|(_, n)| {
                let o = flow_owner.get(n.index).copied().flatten();
                o.is_none() || o == pack
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    let profile_flows = flow_view(None);
    let pack_flows: Vec<HashMap<String, FlowNames>> =
        (0..input.packs.len()).map(|i| flow_view(Some(i))).collect();

    // --- Honeytokens ---------------------------------------------------------------------------
    let mut honeytokens: Vec<HoneytokenDecl> = Vec::new();
    let mut profile_hts: HashMap<String, usize> = HashMap::new();
    for (i, h) in p.honeytokens.iter().enumerate() {
        let l = root.child("honeytokens").index(i);
        if !valid_name(&h.id) || profile_hts.contains_key(&h.id) {
            cx.diags
                .err(l, format!("invalid or duplicate honeytoken id `{}`", h.id));
            continue;
        }
        profile_hts.insert(h.id.clone(), honeytokens.len());
        honeytokens.push(HoneytokenDecl {
            id: h.id.clone(),
            kind: h.kind.clone(),
            pack: None,
        });
    }
    let mut pack_hts: Vec<HashMap<String, usize>> = Vec::new();
    for pk in input.packs {
        let mut m = HashMap::new();
        for (i, h) in pk.spec.honeytokens.iter().enumerate() {
            let l = Location::new(format!("{}/pack.yaml", pk.dir), "")
                .child("honeytokens")
                .index(i);
            if !valid_name(&h.id) || m.contains_key(&h.id) || profile_hts.contains_key(&h.id) {
                cx.diags
                    .err(l, format!("invalid or duplicate honeytoken id `{}`", h.id));
                continue;
            }
            m.insert(h.id.clone(), honeytokens.len());
            honeytokens.push(HoneytokenDecl {
                id: h.id.clone(),
                kind: h.kind.clone(),
                pack: Some(pk.spec.id.clone()),
            });
        }
        pack_hts.push(m);
    }

    // --- Credential extractors: ids ----------------------------------------------------------
    for (i, c) in p.credentials.iter().enumerate() {
        let l = root.child("credentials").index(i);
        if !valid_id(&c.id) || cx.extractors.contains_key(&c.id) {
            cx.diags
                .err(l, format!("invalid or duplicate extractor id `{}`", c.id));
            continue;
        }
        cx.extractors.insert(c.id.clone(), i);
    }

    // --- Variables -----------------------------------------------------------------------------
    let profile_vars = cx.declare_vars(&p.variables, &root.child("variables"));
    let pack_vars: Vec<HashMap<String, VarId>> = input
        .packs
        .iter()
        .map(|pk| {
            cx.declare_vars(
                &pk.spec.variables,
                &Location::new(format!("{}/pack.yaml", pk.dir), "variables"),
            )
        })
        .collect();
    {
        let view = View {
            vars: vec![&profile_vars],
            hts: vec![&profile_hts],
            flows: Some(&profile_flows),
            allow_req: true,
            allow_input: false,
        };
        cx.compile_vars(
            &p.variables,
            &profile_vars,
            &view,
            "profile",
            None,
            &root.child("variables"),
        );
    }
    for (pi, pk) in input.packs.iter().enumerate() {
        let (Some(pv), Some(ph), Some(pfl)) =
            (pack_vars.get(pi), pack_hts.get(pi), pack_flows.get(pi))
        else {
            continue;
        };
        let view = View {
            vars: vec![pv, &profile_vars],
            hts: vec![ph, &profile_hts],
            flows: Some(pfl),
            allow_req: true,
            allow_input: false,
        };
        cx.compile_vars(
            &pk.spec.variables,
            pv,
            &view,
            &format!("pack/{}", pk.spec.id),
            None,
            &Location::new(format!("{}/pack.yaml", pk.dir), "variables"),
        );
    }

    // --- Credentials ---------------------------------------------------------------------------
    let mut credentials = Vec::new();
    for (i, c) in p.credentials.iter().enumerate() {
        let l = root.child("credentials").index(i);
        let fields = c.username.is_some() || c.password.is_some() || c.domain.is_some();
        match (&c.scheme, fields) {
            (None, _) if c.username.is_none() && c.password.is_none() => {
                cx.diags
                    .err(l.clone(), "an extractor reads a username or a password");
            }
            (Some(_), true) => cx.diags.err(
                l.clone(),
                "an extractor with a `scheme` reads no `username`, `password` or `domain`",
            ),
            _ => {}
        }
        let scheme = match &c.scheme {
            None => None,
            Some(sch) => compile_scheme(&mut cx, sch, &l.child("scheme")),
        };
        if let Some(when) =
            cx.compile_cond_at(&c.when, &profile_flows, false, None, &l.child("when"))
        {
            let body_field = |f: &Option<FieldSourceSpec>| {
                matches!(f, Some(FieldSourceSpec::Form(_) | FieldSourceSpec::Json(_)))
            };
            let head_only = !when.reads_body()
                && !body_field(&c.username)
                && !body_field(&c.password)
                && !body_field(&c.domain);
            let verdict_mechanism = match (&c.scheme, &scheme) {
                (_, Some(CompiledScheme::Digest { .. })) => None,
                (Some(AuthSchemeSpec::External(e)), _) => {
                    Some(e.mechanism.clone().unwrap_or_else(|| c.mechanism.clone()))
                }
                _ => Some(c.mechanism.clone()),
            };
            credentials.push(CompiledCredential {
                id: c.id.clone(),
                when,
                mechanism: c.mechanism.clone(),
                username: c.username.clone(),
                password: c.password.clone(),
                domain: c.domain.clone(),
                split_domain: c.split_domain,
                scheme,
                head_only,
                verdict_mechanism,
            });
        }
    }

    // --- Flows ---------------------------------------------------------------------------------
    let mut flows = Vec::new();
    for (file, f, owner) in &flow_specs {
        let l = Location::new(file.as_str(), "");
        let (fview, vars_chain, hts_chain): (&FlowView, Vec<&VarScope>, Vec<&HtScope>) = match owner
        {
            None => (&profile_flows, vec![&profile_vars], vec![&profile_hts]),
            Some(pi) => match (pack_flows.get(*pi), pack_vars.get(*pi), pack_hts.get(*pi)) {
                (Some(a), Some(b), Some(c)) => (a, vec![b, &profile_vars], vec![c, &profile_hts]),
                _ => {
                    // Flow indices must stay aligned with `flow_specs`.
                    cx.diags
                        .err(l.clone(), "internal: pack scope missing for flow");
                    continue;
                }
            },
        };
        if !f.states.contains_key(&f.initial) {
            cx.diags
                .err(l.child("initial"), format!("unknown state `{}`", f.initial));
        }
        let mut states = IndexMap::new();
        for (sname, s) in &f.states {
            let sl = l.child("states").child(sname);
            if !valid_name(sname) {
                cx.diags
                    .err(sl.clone(), format!("invalid state name `{sname}`"));
            }
            if let Some(t) = &s.then
                && !f.states.contains_key(t)
            {
                cx.diags
                    .err(sl.child("then"), format!("unknown state `{t}`"));
            }
            if s.then.is_some() && s.expires_after_secs.is_none() {
                cx.diags
                    .err(sl.child("then"), "`then` needs `expires_after_secs`");
            }
            for v in &s.reset_on_expiry {
                if !f.vars.contains_key(v) {
                    cx.diags.err(
                        sl.child("reset_on_expiry"),
                        format!("unknown variable `{v}`"),
                    );
                }
            }
            states.insert(
                sname.clone(),
                CompiledState {
                    expires_after_secs: s.expires_after_secs,
                    then: s.then.clone(),
                    reset_on_expiry: s.reset_on_expiry.clone(),
                },
            );
        }
        let mut fvars = IndexMap::new();
        for (vname, v) in &f.vars {
            if !valid_name(vname) {
                cx.diags.err(
                    l.child("vars").child(vname),
                    format!("invalid variable name `{vname}`"),
                );
            }
            fvars.insert(
                vname.clone(),
                match v {
                    FlowVarSpec::Int(i) => FlowValue::Int(*i),
                    FlowVarSpec::Text(t) => FlowValue::Text(t.0.clone()),
                },
            );
        }
        let mut transitions = Vec::new();
        for (ti, t) in f.transitions.iter().enumerate() {
            let tl = l.child("transitions").index(ti);
            if !valid_name(&t.on) {
                cx.diags
                    .err(tl.child("on"), format!("invalid event name `{}`", t.on));
            }
            for s in t.from.iter().chain(t.to.iter()) {
                if !f.states.contains_key(s) {
                    cx.diags.err(tl.clone(), format!("unknown state `{s}`"));
                }
            }
            let guard = match &t.guard {
                Some(g) => cx.compile_cond_at(g, fview, true, None, &tl.child("guard")),
                None => None,
            };
            let mut actions = Vec::new();
            for (ai, a) in t.actions.iter().enumerate() {
                let al = tl.child("actions").index(ai);
                match a {
                    ActionSpec::Set(s) => {
                        match f.vars.get(&s.var) {
                            Some(FlowVarSpec::Text(_)) => {}
                            Some(FlowVarSpec::Int(_)) => {
                                cx.diags.err(
                                    al.clone(),
                                    format!(
                                        "`set` needs a text variable; `{}` is an integer",
                                        s.var
                                    ),
                                );
                            }
                            None => cx
                                .diags
                                .err(al.clone(), format!("unknown variable `{}`", s.var)),
                        }
                        let names = Names {
                            vars: &vars_chain,
                            encoders: Rc::clone(&cx.encoders),
                            honeytokens: &hts_chain,
                            flows: Some(fview),
                            params: None,
                            allow_req: true,
                            allow_body_len: false,
                            allow_input: false,
                        };
                        match compile_template(&s.value, &names) {
                            Ok(tp) => actions.push(CompiledAction::Set(s.var.clone(), tp)),
                            Err(m) => cx.diags.err(al.child("set").child("value"), m),
                        }
                    }
                    ActionSpec::Incr(i) => {
                        if !matches!(f.vars.get(&i.var), Some(FlowVarSpec::Int(_))) {
                            cx.diags.err(
                                al.clone(),
                                format!("`incr` needs an integer variable; `{}` is not one", i.var),
                            );
                        }
                        actions.push(CompiledAction::Incr(i.var.clone(), i.by));
                    }
                    ActionSpec::Reset(v) => {
                        if !f.vars.contains_key(v) {
                            cx.diags.err(al.clone(), format!("unknown variable `{v}`"));
                        }
                        actions.push(CompiledAction::Reset(v.clone()));
                    }
                    ActionSpec::ResetAll => actions.push(CompiledAction::ResetAll),
                }
            }
            transitions.push(CompiledTransition {
                on: t.on.clone(),
                from: t.from.clone(),
                guard,
                to: t.to.clone(),
                actions,
            });
        }
        flows.push(CompiledFlow {
            id: f.id.clone(),
            scope: f.scope,
            initial: f.initial.clone(),
            ttl: f.ttl_secs.map(Duration::from_secs),
            vars: fvars,
            states,
            transitions,
            pack: *owner,
        });
    }

    // --- Packs: seeded content -----------------------------------------------------------------
    let mut packs = Vec::new();
    let mut seeded_maps: Vec<HashMap<String, usize>> = Vec::new();
    for (pi, pk) in input.packs.iter().enumerate() {
        let l = Location::new(format!("{}/pack.yaml", pk.dir), "");
        let mut map = HashMap::new();
        let mut seeded = Vec::new();
        let (Some(pv), Some(ph), Some(pfl)) =
            (pack_vars.get(pi), pack_hts.get(pi), pack_flows.get(pi))
        else {
            continue;
        };
        let view = View {
            vars: vec![pv, &profile_vars],
            hts: vec![ph, &profile_hts],
            flows: Some(pfl),
            allow_req: true,
            allow_input: false,
        };
        for (si, s) in pk.spec.seeded_content.iter().enumerate() {
            let sl = l.child("seeded_content").index(si);
            if !valid_id(&s.id) || map.contains_key(&s.id) {
                cx.diags.err(
                    sl.child("id"),
                    format!("invalid or duplicate seeded id `{}`", s.id),
                );
                continue;
            }
            if s.body.seeded.is_some() {
                cx.diags
                    .err(sl.child("body"), "seeded content cannot nest `seeded`");
                continue;
            }
            let names = cx.names(&view, None, false, false);
            if let Some(body) = cx.compile_body(&s.body, &names, None, &sl.child("body")) {
                map.insert(s.id.clone(), seeded.len());
                seeded.push(CompiledSeeded {
                    id: s.id.clone(),
                    path: s.path.clone(),
                    body,
                    metadata: s.metadata.clone(),
                    stateful_vars: Vec::new(),
                });
            }
        }
        seeded_maps.push(map);
        packs.push(CompiledPack {
            spec: pk.spec.clone(),
            seeded,
        });
    }

    // --- Layers --------------------------------------------------------------------------------
    let mut layers: Vec<CompiledLayer> = Vec::new();
    let mut layer_ids: HashMap<String, usize> = HashMap::new();
    let mut wrap_sources: Vec<(usize, usize, Vec<Source>, Location)> = Vec::new();
    if p.layers.is_empty() {
        layers.push(CompiledLayer {
            id: "default".into(),
            answers_when: None,
            next_on_no_match: false,
            fallback: None,
            wraps: Vec::new(),
        });
    }
    for (i, ly) in p.layers.iter().enumerate() {
        let l = root.child("layers").index(i);
        if !valid_id(&ly.id) || layer_ids.contains_key(&ly.id) {
            cx.diags.err(
                l.child("id"),
                format!("invalid or duplicate layer id `{}`", ly.id),
            );
            continue;
        }
        let answers_when = match &ly.answers_when {
            Some(c) => cx.compile_cond_at(c, &profile_flows, true, None, &l.child("answers_when")),
            None => {
                if i + 1 != p.layers.len() {
                    cx.diags.warn(
                        l.clone(),
                        "a layer without `answers_when` answers everything; later layers are unreachable",
                    );
                }
                None
            }
        };
        let mut wraps = Vec::new();
        if !ly.wrap.is_empty() && i + 1 == p.layers.len() {
            cx.diags.warn(
                l.child("wrap"),
                "the last layer has no layer behind it; its `wrap` never applies",
            );
        }
        let view = View {
            vars: vec![&profile_vars],
            hts: vec![&profile_hts],
            flows: Some(&profile_flows),
            allow_req: true,
            allow_input: false,
        };
        for (wi, w) in ly.wrap.iter().enumerate() {
            let wl = l.child("wrap").index(wi);
            let when = match &w.when {
                Some(c) => {
                    match cx.compile_cond_at(c, &profile_flows, true, None, &wl.child("when")) {
                        Some(c) => Some(c),
                        None => continue,
                    }
                }
                None => None,
            };
            for (hi, h) in w.set_headers.iter().enumerate() {
                if matches!(h, HeaderSpec::Raw(_)) {
                    cx.diags.err(
                        wl.child("set_headers").index(hi),
                        "`set_headers` entries name their header (`[name, value]`)",
                    );
                }
            }
            let names = cx.names(&view, None, true, false);
            let set = cx.compile_headers(&w.set_headers, &names, &wl.child("set_headers"));
            let prepend =
                cx.compile_headers(&w.prepend_headers, &names, &wl.child("prepend_headers"));
            let append = cx.compile_headers(&w.append_headers, &names, &wl.child("append_headers"));
            let sources = collect_sources(|f| {
                walk_headers(&set, f);
                walk_headers(&prepend, f);
                walk_headers(&append, f);
            });
            wrap_sources.push((layers.len(), wraps.len(), sources, wl));
            wraps.push(CompiledWrap {
                when,
                status: w.status.as_ref().map(crate::cond::Range::from),
                remove: w
                    .remove_headers
                    .iter()
                    .map(|n| n.as_bytes().to_ascii_lowercase())
                    .collect(),
                set,
                prepend,
                append,
                stateful_vars: Vec::new(),
            });
        }
        layer_ids.insert(ly.id.clone(), layers.len());
        layers.push(CompiledLayer {
            id: ly.id.clone(),
            answers_when,
            next_on_no_match: ly.on_no_match == crate::spec::NoMatchSpec::Next,
            fallback: None,
            wraps,
        });
    }

    // --- Routes --------------------------------------------------------------------------------
    let mut routes: Vec<CompiledRoute> = Vec::new();
    let mut route_ids: HashMap<String, usize> = HashMap::new();
    let mut route_sources: Vec<(Vec<Source>, Location)> = Vec::new();
    let mut route_files: Vec<(&str, &RouteFileSpec, Option<usize>)> = input
        .routes
        .iter()
        .map(|(f, r)| (f.as_str(), r, None))
        .collect();
    for (pi, pk) in input.packs.iter().enumerate() {
        for (f, r) in &pk.routes {
            route_files.push((f.as_str(), r, Some(pi)));
        }
    }
    // Interim responses, by the route they precede.
    let mut interim_by_route: HashMap<&str, Vec<(Location, &InterimSpec)>> = HashMap::new();
    for (file, f) in input.interims {
        for (ii, it) in f.interim.iter().enumerate() {
            let il = Location::new(file.as_str(), "").child("interim").index(ii);
            interim_by_route
                .entry(it.route.as_str())
                .or_default()
                .push((il, it));
        }
    }
    // (route, interim, sources) of each compiled interim response.
    let mut interim_sources: Vec<(usize, usize, Vec<Source>)> = Vec::new();
    let mut order = 0usize;
    for (file, rf, pack) in route_files {
        for (ri, r) in rf.routes.iter().enumerate() {
            let l = Location::new(file, "").child("routes").index(ri);
            order += 1;
            if !valid_id(&r.id) {
                cx.diags
                    .err(l.child("id"), format!("invalid route id `{}`", r.id));
                continue;
            }
            if route_ids.contains_key(&r.id) {
                cx.diags
                    .err(l.child("id"), format!("duplicate route id `{}`", r.id));
                continue;
            }
            let layer = match (&r.layer, p.layers.len()) {
                (None, 0) => 0,
                (Some(id), 0) => {
                    cx.diags.err(
                        l.child("layer"),
                        format!("layer `{id}` named but the profile declares no layers"),
                    );
                    continue;
                }
                (None, 1) => 0,
                (None, _) => {
                    cx.diags
                        .err(l.child("layer"), "the profile declares layers; name one");
                    continue;
                }
                (Some(id), _) => match layer_ids.get(id) {
                    Some(&i) => i,
                    None => {
                        cx.diags
                            .err(l.child("layer"), format!("unknown layer `{id}`"));
                        continue;
                    }
                },
            };
            let (fview, pv, ph): (&FlowView, Option<&VarScope>, Option<&HtScope>) = match pack {
                None => (&profile_flows, None, None),
                Some(pi) => match (pack_flows.get(pi), pack_vars.get(pi), pack_hts.get(pi)) {
                    (Some(a), b, c) => (a, b, c),
                    _ => continue,
                },
            };
            // Key.
            let mut params: Option<Vec<String>> = None;
            let mut key_sources: Vec<Source> = Vec::new();
            let key = match &r.matcher {
                MatchSpec::ExactRendered(e) => {
                    let el = l.child("match").child("exact_rendered");
                    if e.method.0.is_empty() {
                        cx.diags.err(el.child("method"), "method is not empty");
                        continue;
                    }
                    // Persona facts and literals are rendered once per decoy; the local
                    // address (`req.local_ip`, `req.local_port`, `req.local_host`) once per
                    // request, for absolute-form targets naming the address the client hit.
                    let names = Names {
                        vars: &[],
                        encoders: Rc::clone(&cx.encoders),
                        honeytokens: &[],
                        flows: None,
                        params: None,
                        allow_req: true,
                        allow_body_len: false,
                        allow_input: false,
                    };
                    let target = match compile_template(&e.target, &names) {
                        Ok(t) => t,
                        Err(m) => {
                            cx.diags.err(el.child("target"), m);
                            continue;
                        }
                    };
                    let sources = collect_sources(|f| target.walk(f));
                    let local = |s: &Source| {
                        matches!(
                            s,
                            Source::Req(ReqPart::LocalIp | ReqPart::LocalPort | ReqPart::LocalHost)
                        )
                    };
                    if !sources
                        .iter()
                        .all(|s| matches!(s, Source::Fact(_)) || local(s))
                    {
                        cx.diags.err(
                            el.child("target"),
                            "the target may only read persona facts and `req.local_ip`, \
                             `req.local_port`, `req.local_host`",
                        );
                        continue;
                    }
                    let per_connection = sources.iter().any(local);
                    key_sources = sources.into_iter().filter(|s| !local(s)).collect();
                    RouteKey::ExactRendered {
                        method: e.method.0.clone(),
                        target,
                        per_connection,
                    }
                }
                MatchSpec::Exact(e) => {
                    if e.method.0.is_empty() || e.target.0.is_empty() {
                        cx.diags.err(
                            l.child("match").child("exact"),
                            "method and target are not empty",
                        );
                        continue;
                    }
                    RouteKey::Exact {
                        method: e.method.0.clone(),
                        target: e.target.0.clone(),
                    }
                }
                MatchSpec::Parametric(pm) => {
                    let ml = l.child("match").child("parametric");
                    let pattern =
                        match PathPattern::compile(&pm.path, &pm.normalise, pm.case_insensitive) {
                            Ok(pt) => pt,
                            Err(m) => {
                                cx.diags.err(ml.child("path"), m);
                                continue;
                            }
                        };
                    let method = match &pm.method {
                        Some(m) => match BytesMatcher::compile(m, input.regex_limit) {
                            Ok(b) => Some(b),
                            Err(e) => {
                                cx.diags.err(ml.child("method"), e);
                                continue;
                            }
                        },
                        None => None,
                    };
                    let query = match &pm.query {
                        Some(m) => match BytesMatcher::compile(m, input.regex_limit) {
                            Ok(b) => Some(b),
                            Err(e) => {
                                cx.diags.err(ml.child("query"), e);
                                continue;
                            }
                        },
                        None => None,
                    };
                    params = Some(pattern.names.clone());
                    RouteKey::Parametric {
                        method,
                        pattern,
                        query,
                    }
                }
                MatchSpec::Class(c) => {
                    if r.when.is_none() {
                        cx.diags.err(l.child("when"), "a class rule needs `when`");
                    }
                    RouteKey::Class {
                        validated: c.validated,
                    }
                }
            };
            // Route variables.
            let route_vars = cx.declare_vars(&r.vars, &l.child("vars"));
            let mut vchain: Vec<&HashMap<String, VarId>> = vec![&route_vars];
            if let Some(pv) = pv {
                vchain.push(pv);
            }
            vchain.push(&profile_vars);
            let mut hchain: Vec<&HashMap<String, usize>> = Vec::new();
            if let Some(ph) = ph {
                hchain.push(ph);
            }
            hchain.push(&profile_hts);
            let view = View {
                vars: vchain,
                hts: hchain,
                flows: Some(fview),
                allow_req: true,
                allow_input: false,
            };
            cx.compile_vars(
                &r.vars,
                &route_vars,
                &view,
                &format!("route/{}", r.id),
                params.as_deref(),
                &l.child("vars"),
            );
            let when = match &r.when {
                Some(w) => {
                    match cx.compile_cond_at(w, fview, true, params.as_deref(), &l.child("when")) {
                        Some(c) => Some(c),
                        None => continue,
                    }
                }
                None => None,
            };
            if r.forms.len() > MAX_ROUTE_FORMS {
                cx.diags.err(
                    l.child("forms"),
                    format!("more than {MAX_ROUTE_FORMS} request forms"),
                );
                continue;
            }
            let seeded = pack.and_then(|pi| seeded_maps.get(pi).map(|m| (pi, m)));
            let Some((response, connection)) = cx.compile_response(
                &r.response,
                &view,
                params.as_deref(),
                seeded,
                &l.child("response"),
            ) else {
                continue;
            };
            let latency_idx = match &r.latency {
                Some(n) => match latency_names.get(n) {
                    Some(&i) => Some(i),
                    None => {
                        cx.diags
                            .err(l.child("latency"), format!("unknown latency class `{n}`"));
                        None
                    }
                },
                None => None,
            };
            let mut events = Vec::new();
            for (ei, e) in r.events.iter().enumerate() {
                let el = l.child("events").index(ei);
                match fview.get(&e.flow) {
                    Some(fl) => {
                        let has = flow_specs
                            .get(fl.index)
                            .is_some_and(|(_, f, _)| f.transitions.iter().any(|t| t.on == e.event));
                        if !has {
                            cx.diags.err(
                                el,
                                format!("flow `{}` has no transition on `{}`", e.flow, e.event),
                            );
                        } else {
                            events.push((fl.index, e.event.clone()));
                        }
                    }
                    None => cx
                        .diags
                        .err(el, format!("unknown or invisible flow `{}`", e.flow)),
                }
            }
            match (pack, r.stage) {
                (Some(_), None) => cx
                    .diags
                    .err(l.child("stage"), "a vuln-pack route names its stage"),
                (None, Some(_)) => cx
                    .diags
                    .err(l.child("stage"), "only vuln-pack routes have a stage"),
                _ => {}
            }
            if r.handoff {
                let ok = pack
                    .and_then(|pi| input.packs.get(pi))
                    .is_some_and(|pk| pk.spec.handoff.is_some());
                if !ok {
                    cx.diags.err(
                        l.child("handoff"),
                        "`handoff` needs a vuln pack with a `handoff` descriptor",
                    );
                }
            }
            if let Some(sig) = &r.signature
                && !valid_id(sig)
            {
                cx.diags.err(l.child("signature"), "invalid signature id");
            }
            let mut sources = collect_sources(|f| walk_response(&response, &packs, f));
            sources.extend(key_sources);
            let mut interim = Vec::new();
            for (il, it) in interim_by_route.remove(r.id.as_str()).unwrap_or_default() {
                if let Some(ci) = compile_interim(
                    &mut cx,
                    it,
                    &view,
                    params.as_deref(),
                    fview,
                    &latency_names,
                    &il,
                ) {
                    let isrc = collect_sources(|f| ci.walk(f));
                    sources.extend(isrc.iter().cloned());
                    interim_sources.push((routes.len(), interim.len(), isrc));
                    interim.push(ci);
                }
            }
            route_sources.push((sources, l.clone()));
            route_ids.insert(r.id.clone(), routes.len());
            routes.push(CompiledRoute {
                id: r.id.clone(),
                layer,
                key,
                when,
                forms: r.forms.clone(),
                priority: r.priority,
                response,
                connection,
                latency: latency_idx,
                events,
                signature: r.signature.clone(),
                pack,
                stage: r.stage,
                handoff: r.handoff,
                evidence: r.evidence.clone(),
                order,
                stateful_vars: Vec::new(),
                before_body: r.before_body.map(|b| b.body),
                interim,
            });
        }
    }
    let mut orphans: Vec<(Location, &str)> = interim_by_route
        .into_iter()
        .flat_map(|(id, v)| v.into_iter().map(move |(l, _)| (l, id)))
        .collect();
    orphans.sort_by(|a, b| (&a.0.file, &a.0.path).cmp(&(&b.0.file, &b.0.path)));
    for (l, id) in orphans {
        cx.diags
            .err(l.child("route"), format!("unknown route `{id}`"));
    }

    // --- Fallbacks -----------------------------------------------------------------------------
    let resolve_fallback = |id: &str, l: Location, diags: &mut Diags| -> Option<usize> {
        match route_ids.get(id) {
            Some(&i) if routes.get(i).is_some_and(|r| r.pack.is_none()) => Some(i),
            Some(_) => {
                diags.err(l, format!("fallback route `{id}` belongs to a vuln pack"));
                None
            }
            None => {
                diags.err(l, format!("unknown fallback route `{id}`"));
                None
            }
        }
    };
    for (i, ly) in p.layers.iter().enumerate() {
        if let Some(fb) = &ly.fallback {
            let r = resolve_fallback(
                fb,
                root.child("layers").index(i).child("fallback"),
                &mut cx.diags,
            );
            if let Some(layer) = layers.iter_mut().find(|x| x.id == ly.id) {
                layer.fallback = r;
            }
        }
    }
    let miss_fallback = match &p.miss.fallback {
        Some(fb) => resolve_fallback(fb, root.child("miss").child("fallback"), &mut cx.diags),
        None => None,
    };
    let miss_tls_fallback = match &p.miss.tls_fallback {
        Some(fb) => resolve_fallback(fb, root.child("miss").child("tls_fallback"), &mut cx.diags),
        None => None,
    };

    // --- Texts ---------------------------------------------------------------------------------
    let mut texts_raw: IndexMap<String, Template> = IndexMap::new();
    {
        let vars_chain = [&profile_vars];
        let hts_chain = [&profile_hts];
        let names = Names {
            vars: &vars_chain,
            encoders: Rc::clone(&cx.encoders),
            honeytokens: &hts_chain,
            flows: None,
            params: None,
            allow_req: false,
            allow_body_len: false,
            allow_input: true,
        };
        for (name, t) in &p.texts {
            let l = root.child("texts").child(name);
            if !valid_id(name) {
                cx.diags.err(l, format!("invalid text name `{name}`"));
                continue;
            }
            match compile_template(t, &names) {
                Ok(t) => {
                    texts_raw.insert(name.clone(), t);
                }
                Err(m) => cx.diags.err(l, m),
            }
        }
    }

    // --- Variables: finalise -------------------------------------------------------------------
    if cx.diags.has_errors() {
        return Err(cx.diags.0);
    }
    let vars: Vec<CompiledVar> = cx.vars.drain(..).flatten().collect();
    let rank = match topo_rank(&vars) {
        Ok(r) => r,
        Err(v) => {
            let (loc, name) = vars
                .get(v)
                .map(|x| (x.location.clone(), x.name.clone()))
                .unwrap_or_default();
            cx.diags.err(
                loc,
                format!("variable `{name}` is part of a reference cycle"),
            );
            return Err(cx.diags.0);
        }
    };

    // Texts and seeded content must not read the request.
    let mut texts = IndexMap::new();
    for (name, t) in texts_raw {
        let sources = collect_sources(|f| t.walk(f));
        if uses_request(&sources, &vars) {
            cx.diags.err(
                root.child("texts").child(&name),
                "a text cannot use request-derived variables",
            );
            continue;
        }
        let sv = stateful_order(&var_refs(&sources), &vars, &rank);
        texts.insert(name, (t, sv));
    }
    for (pi, pk) in packs.iter_mut().enumerate() {
        for (si, s) in pk.seeded.iter_mut().enumerate() {
            // Seeded content is never itself seeded, so no pack table is needed.
            let sources = collect_sources(|f| crate::model::walk_body(&s.body, &[], f));
            if uses_request(&sources, &vars) {
                let dir = input
                    .packs
                    .get(pi)
                    .map(|p| p.dir.clone())
                    .unwrap_or_default();
                cx.diags.err(
                    Location::new(format!("{dir}/pack.yaml"), "seeded_content").index(si),
                    "seeded content cannot use request-derived variables",
                );
            }
            s.stateful_vars = stateful_order(&var_refs(&sources), &vars, &rank);
        }
    }

    // Per-route stateful closure (response + transitions of its events).
    for (ri, route) in routes.iter_mut().enumerate() {
        let mut sources = route_sources
            .get(ri)
            .map(|(s, _)| s.clone())
            .unwrap_or_default();
        for (fi, ev) in &route.events {
            if let Some(f) = flows.get(*fi) {
                for t in f.transitions.iter().filter(|t| &t.on == ev) {
                    for a in &t.actions {
                        if let CompiledAction::Set(_, tp) = a {
                            tp.walk(&mut |s| sources.push(s.clone()));
                        }
                    }
                }
            }
        }
        route.stateful_vars = stateful_order(&var_refs(&sources), &vars, &rank);
    }
    for (li, wi, sources, _) in &wrap_sources {
        if let Some(w) = layers.get_mut(*li).and_then(|l| l.wraps.get_mut(*wi)) {
            w.stateful_vars = stateful_order(&var_refs(sources), &vars, &rank);
        }
    }
    for (ri, ii, sources) in &interim_sources {
        if let Some(ci) = routes.get_mut(*ri).and_then(|r| r.interim.get_mut(*ii)) {
            ci.stateful_vars = stateful_order(&var_refs(sources), &vars, &rank);
        }
    }

    // --- Facts referenced ------------------------------------------------------------------------
    let mut fact_refs: Vec<FactRef> = Vec::new();
    let mut push_facts = |sources: &[Source], loc: &Location, pack: Option<usize>| {
        for s in sources {
            if let Source::Fact(p) = s {
                fact_refs.push(FactRef {
                    path: p.clone(),
                    location: loc.clone(),
                    pack,
                });
            }
        }
    };
    let pack_of_owner = |owner: &str| -> Option<usize> {
        owner
            .strip_prefix("pack/")
            .and_then(|id| pack_index.get(id).copied())
    };
    for v in &vars {
        let pack = pack_of_owner(&v.owner).or_else(|| {
            v.owner
                .strip_prefix("route/")
                .and_then(|id| route_ids.get(id))
                .and_then(|&i| routes.get(i))
                .and_then(|r| r.pack)
        });
        push_facts(&collect_sources(|f| v.generator.walk(f)), &v.location, pack);
    }
    for (ri, (sources, loc)) in route_sources.iter().enumerate() {
        push_facts(sources, loc, routes.get(ri).and_then(|r| r.pack));
    }
    for (_, _, sources, loc) in &wrap_sources {
        push_facts(sources, loc, None);
    }
    for (ci, c) in credentials.iter().enumerate() {
        if let Some(CompiledScheme::Digest { realm, .. }) = &c.scheme {
            push_facts(
                &collect_sources(|f| realm.walk(f)),
                &root.child("credentials").index(ci).child("scheme"),
                None,
            );
        }
    }
    for (name, (t, _)) in &texts {
        push_facts(
            &collect_sources(|f| t.walk(f)),
            &root.child("texts").child(name),
            None,
        );
    }
    for f in &flows {
        for t in &f.transitions {
            for a in &t.actions {
                if let CompiledAction::Set(_, tp) = a {
                    push_facts(
                        &collect_sources(|cb| tp.walk(cb)),
                        &Location::new("", format!("flow {}", f.id)),
                        f.pack,
                    );
                }
            }
        }
    }
    for (pi, pk) in packs.iter().enumerate() {
        for s in &pk.seeded {
            let sources = collect_sources(|f| crate::model::walk_body(&s.body, &packs, f));
            push_facts(
                &sources,
                &Location::new(
                    format!("vuln-packs/{}/pack.yaml", pk.spec.id),
                    format!("seeded_content.{}", s.id),
                ),
                Some(pi),
            );
        }
    }

    // --- Warnings ------------------------------------------------------------------------------
    for sha in input.blobs.keys() {
        if !cx.blobs_used.contains(sha) {
            cx.diags.warn(
                Location::new(format!("blobs/{sha}"), ""),
                "blob is not referenced",
            );
        }
    }
    for h in input.handlers {
        if !cx.handlers_used.contains(h) {
            cx.diags.warn(
                Location::new(format!("handlers/{h}.wasm"), ""),
                "handler is not referenced",
            );
        }
    }
    for (pi, pk) in input.packs.iter().enumerate() {
        let has_entry = routes.iter().any(|r| {
            r.pack == Some(pi)
                && matches!(
                    r.stage,
                    Some(crate::spec::StageSpec::Detect | crate::spec::StageSpec::Trigger)
                )
        });
        if !has_entry {
            cx.diags.warn(
                Location::new(format!("{}/pack.yaml", pk.dir), ""),
                "pack has no detect or trigger route",
            );
        }
    }

    if cx.diags.has_errors() {
        return Err(cx.diags.0);
    }
    let mut count_scopes = Vec::new();
    {
        let mut add = |c: &crate::cond::Cond| c.count_scopes(&mut count_scopes);
        for l in &layers {
            l.answers_when.iter().for_each(&mut add);
            for w in &l.wraps {
                w.when.iter().for_each(&mut add);
            }
        }
        for r in &routes {
            r.when.iter().for_each(&mut add);
            for i in &r.interim {
                i.when.iter().for_each(&mut add);
            }
        }
        for f in &flows {
            for t in &f.transitions {
                t.guard.iter().for_each(&mut add);
            }
        }
        for c in &credentials {
            add(&c.when);
        }
    }
    // Scopes `request_count(…)` reads in templates.
    {
        let mut add = |s: &Source| {
            if let Source::RequestCount(f) = s
                && !count_scopes.contains(&f.scope)
            {
                count_scopes.push(f.scope);
            }
        };
        for v in &vars {
            v.generator.walk(&mut add);
        }
        for (sources, _) in &route_sources {
            sources.iter().for_each(&mut add);
        }
        for (_, _, sources, _) in &wrap_sources {
            sources.iter().for_each(&mut add);
        }
        for f in &flows {
            for t in &f.transitions {
                for a in &t.actions {
                    if let CompiledAction::Set(_, tp) = a {
                        tp.walk(&mut add);
                    }
                }
            }
        }
    }
    let mut latency_names: Vec<(String, usize)> = latency_names.into_iter().collect();
    latency_names.sort_by_key(|(_, i)| *i);
    Ok((
        CompiledProfile {
            vars,
            encoders,
            honeytokens,
            layers,
            routes,
            flows,
            packs,
            credentials,
            latency,
            latency_names: latency_names.into_iter().map(|(n, _)| n).collect(),
            default_latency,
            texts,
            miss_fallback,
            miss_tls_fallback,
            head_as_get: p.head_as_get,
            canonical: p.canonical.clone(),
            fact_refs,
            limits,
            count_scopes,
        },
        cx.diags.0,
    ))
}
