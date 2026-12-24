//! Compiled matchers and conditions.

use std::collections::HashMap;

use regex::bytes::{Regex, RegexBuilder};
use rsh_base::ConnInfo;

use crate::range::byte_range;
use crate::request::{RequestParts, normalise};
use crate::spec::{
    AuthFailureSpec, AuthStateSpec, BytesMatchSpec, ConditionSpec, CountScopeSpec, FieldFromSpec,
    NormaliseSpec, OccurrenceSpec, OrderModeSpec, RangeAsk, RangeSpec, ValuePieceSpec,
};
use crate::state::{FlowInstance, FlowValue};
use crate::template::{FactPath, FlowNames, scalar_bytes};

/// Inclusive range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Range {
    pub min: Option<i64>,
    pub max: Option<i64>,
}

impl From<&RangeSpec> for Range {
    fn from(r: &RangeSpec) -> Self {
        Self {
            min: r.min,
            max: r.max,
        }
    }
}

impl Range {
    pub(crate) fn contains(&self, v: i64) -> bool {
        self.min.is_none_or(|m| v >= m) && self.max.is_none_or(|m| v <= m)
    }

    pub(crate) fn contains_len(&self, n: usize) -> bool {
        self.contains(i64::try_from(n).unwrap_or(i64::MAX))
    }

    pub(crate) fn contains_u64(&self, n: u64) -> bool {
        self.contains(i64::try_from(n).unwrap_or(i64::MAX))
    }
}

/// A compiled [`BytesMatchSpec`].
#[derive(Clone, Debug)]
pub(crate) struct BytesMatcher {
    normalise: Vec<NormaliseSpec>,
    ci: bool,
    equals: Option<Vec<u8>>,
    one_of: Vec<Vec<u8>>,
    prefix: Option<Vec<u8>>,
    suffix: Option<Vec<u8>>,
    contains: Option<Vec<u8>>,
    regex: Option<Regex>,
    length: Option<Range>,
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

impl BytesMatcher {
    pub(crate) fn compile(spec: &BytesMatchSpec, regex_limit: usize) -> Result<Self, String> {
        let fold = |v: &[u8]| {
            if spec.case_insensitive {
                v.to_ascii_lowercase()
            } else {
                v.to_vec()
            }
        };
        let regex = match &spec.regex {
            Some(r) => Some(
                RegexBuilder::new(r)
                    .case_insensitive(spec.case_insensitive)
                    .size_limit(regex_limit)
                    .dfa_size_limit(regex_limit)
                    .build()
                    .map_err(|e| format!("invalid regex: {e}"))?,
            ),
            None => None,
        };
        Ok(Self {
            normalise: spec.normalise.clone(),
            ci: spec.case_insensitive,
            equals: spec.equals.as_ref().map(|l| fold(l.as_bytes())),
            one_of: spec
                .one_of
                .iter()
                .flatten()
                .map(|l| fold(l.as_bytes()))
                .collect(),
            prefix: spec.prefix.as_ref().map(|l| fold(l.as_bytes())),
            suffix: spec.suffix.as_ref().map(|l| fold(l.as_bytes())),
            contains: spec.contains.as_ref().map(|l| fold(l.as_bytes())),
            regex,
            length: spec.length.as_ref().map(Range::from),
        })
    }

    pub(crate) fn matches(&self, subject: &[u8]) -> bool {
        let normalised;
        let subject = if self.normalise.is_empty() {
            subject
        } else {
            normalised = normalise(&self.normalise, subject);
            &normalised
        };
        if let Some(r) = &self.length
            && !r.contains_len(subject.len())
        {
            return false;
        }
        if let Some(re) = &self.regex
            && !re.is_match(subject)
        {
            return false;
        }
        let folded;
        let s = if self.ci {
            folded = subject.to_ascii_lowercase();
            &folded
        } else {
            subject
        };
        if let Some(e) = &self.equals
            && s != e.as_slice()
        {
            return false;
        }
        if !self.one_of.is_empty() && !self.one_of.iter().any(|o| o.as_slice() == s) {
            return false;
        }
        if let Some(p) = &self.prefix
            && !s.starts_with(p)
        {
            return false;
        }
        if let Some(p) = &self.suffix
            && !s.ends_with(p)
        {
            return false;
        }
        if let Some(p) = &self.contains
            && !find(s, p)
        {
            return false;
        }
        true
    }
}

/// One segment of a path pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PatSeg {
    Lit(Vec<u8>),
    /// `lits[0] {names[0]} lits[1] {names[1]} … lits[n]`: one literal more than parameters;
    /// the literals between two parameters are not empty.
    Params {
        lits: Vec<Vec<u8>>,
        names: Vec<String>,
    },
}

/// A parametric path pattern: `/owa/{version}/themes/{file}.css`, `/static/{rest*}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PathPattern {
    segs: Vec<PatSeg>,
    rest: Option<String>,
    normalise: Vec<NormaliseSpec>,
    ci: bool,
    pub names: Vec<String>,
}

fn valid_param_name(n: &str) -> bool {
    !n.is_empty()
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl PathPattern {
    pub(crate) fn compile(
        path: &str,
        normalise: &[NormaliseSpec],
        ci: bool,
    ) -> Result<Self, String> {
        let body = path
            .strip_prefix('/')
            .ok_or_else(|| "a path pattern starts with `/`".to_owned())?;
        let parts: Vec<&str> = body.split('/').collect();
        let mut segs = Vec::new();
        let mut rest = None;
        let mut names: Vec<String> = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            if !part.contains(['{', '}']) {
                segs.push(PatSeg::Lit(part.as_bytes().to_vec()));
                continue;
            }
            // Split the segment into literals and `{name}` placeholders.
            let mut lits: Vec<Vec<u8>> = Vec::new();
            let mut seg_names: Vec<String> = Vec::new();
            let mut cur = *part;
            loop {
                let Some(o) = cur.find('{') else {
                    if cur.contains('}') {
                        return Err(format!("unbalanced braces in segment `{part}`"));
                    }
                    lits.push(cur.as_bytes().to_vec());
                    break;
                };
                let lit = &cur[..o];
                if lit.contains('}') {
                    return Err(format!("unbalanced braces in segment `{part}`"));
                }
                if !seg_names.is_empty() && lit.is_empty() {
                    return Err(format!(
                        "segment `{part}` has two adjacent parameters; separate them with literal text"
                    ));
                }
                let after = &cur[o + 1..];
                let c = after
                    .find('}')
                    .ok_or_else(|| format!("unbalanced braces in segment `{part}`"))?;
                let inner = &after[..c];
                if inner.contains('{') {
                    return Err(format!("unbalanced braces in segment `{part}`"));
                }
                lits.push(lit.as_bytes().to_vec());
                seg_names.push(inner.to_owned());
                cur = &after[c + 1..];
            }
            if let [only] = seg_names.as_slice()
                && let Some(name) = only.strip_suffix('*')
            {
                let whole = lits.iter().all(Vec::is_empty);
                if !whole || i + 1 != parts.len() {
                    return Err(format!("`{{{only}}}` must be the whole last segment"));
                }
                if !valid_param_name(name) {
                    return Err(format!("invalid parameter name `{name}`"));
                }
                if names.iter().any(|n| n == name) {
                    return Err(format!("duplicate parameter `{name}`"));
                }
                names.push(name.to_owned());
                rest = Some(name.to_owned());
                continue;
            }
            for n in &seg_names {
                if n.ends_with('*') {
                    return Err(format!("`{{{n}}}` must be the whole last segment"));
                }
                if !valid_param_name(n) {
                    return Err(format!("invalid parameter name `{n}`"));
                }
                if names.iter().any(|x| x == n) {
                    return Err(format!("duplicate parameter `{n}`"));
                }
                names.push(n.clone());
            }
            segs.push(PatSeg::Params {
                lits,
                names: seg_names,
            });
        }
        Ok(Self {
            segs,
            rest,
            normalise: normalise.to_vec(),
            ci,
            names,
        })
    }

    /// First position at or after `from` where `needle` occurs in `hay`.
    fn find_from(&self, hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
        let tail = hay.get(from..)?;
        if needle.is_empty() || needle.len() > tail.len() {
            return None;
        }
        tail.windows(needle.len())
            .position(|w| self.lit_eq(w, needle))
            .and_then(|p| p.checked_add(from))
    }

    /// Captures of one multi-parameter segment: each parameter but the last ends at the
    /// first occurrence of the literal after it (leftmost split); every capture is non-empty.
    fn match_params(
        &self,
        lits: &[Vec<u8>],
        names: &[String],
        part: &[u8],
        out: &mut Vec<(String, Vec<u8>)>,
    ) -> Option<()> {
        let first = lits.first()?;
        let last = lits.last()?;
        let min = first
            .len()
            .checked_add(last.len())?
            .checked_add(names.len())?;
        if part.len() < min {
            return None;
        }
        let (head, tail) = part.split_at(first.len());
        let (mid, end) = tail.split_at(tail.len().checked_sub(last.len())?);
        if !self.lit_eq(head, first) || !self.lit_eq(end, last) {
            return None;
        }
        let mut pos = 0usize;
        let count = names.len();
        for (k, name) in names.iter().enumerate() {
            if k + 1 == count {
                let v = mid.get(pos..)?;
                if v.is_empty() {
                    return None;
                }
                out.push((name.clone(), v.to_vec()));
                break;
            }
            let sep = lits.get(k + 1)?;
            let at = self.find_from(mid, sep, pos.checked_add(1)?)?;
            out.push((name.clone(), mid.get(pos..at)?.to_vec()));
            pos = at.checked_add(sep.len())?;
        }
        Some(())
    }

    fn lit_eq(&self, a: &[u8], b: &[u8]) -> bool {
        if self.ci {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    }

    /// Captured parameters when `path` matches.
    pub(crate) fn matches(&self, path: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
        let normalised;
        let path = if self.normalise.is_empty() {
            path
        } else {
            normalised = normalise(&self.normalise, path);
            &normalised
        };
        let body = path.strip_prefix(b"/")?;
        let parts: Vec<&[u8]> = body.split(|&b| b == b'/').collect();
        let fixed = self.segs.len();
        if self.rest.is_some() {
            if parts.len() <= fixed {
                return None;
            }
        } else if parts.len() != fixed {
            return None;
        }
        let mut out = Vec::new();
        for (seg, part) in self.segs.iter().zip(parts.iter()) {
            match seg {
                PatSeg::Lit(l) => {
                    if !self.lit_eq(l, part) {
                        return None;
                    }
                }
                PatSeg::Params { lits, names } => {
                    self.match_params(lits, names, part, &mut out)?;
                }
            }
        }
        if let Some(name) = &self.rest {
            let rest = parts.get(fixed..).unwrap_or(&[]).join(&b'/');
            out.push((name.clone(), rest));
        }
        Some(out)
    }
}

/// A compiled condition.
#[derive(Clone, Debug)]
pub(crate) enum Cond {
    All(Vec<Cond>),
    Any(Vec<Cond>),
    Not(Box<Cond>),
    Always(bool),
    Method(BytesMatcher),
    Target(BytesMatcher),
    Path(BytesMatcher),
    Query(BytesMatcher),
    QueryPresent(bool),
    Version(BytesMatcher),
    Header {
        name: Vec<u8>,
        case_sensitive: bool,
        present: Option<bool>,
        value: Option<BytesMatcher>,
        occurrence: OccurrenceSpec,
        count: Option<Range>,
    },
    HeaderFacts {
        /// Lower case.
        name: Vec<u8>,
        /// Literal bytes, or the fact that gives them.
        pieces: Vec<Result<Vec<u8>, FactPath>>,
        list: bool,
    },
    HeaderOrder {
        names: Vec<Vec<u8>>,
        mode: OrderModeSpec,
        case_sensitive: bool,
    },
    HeaderCount(Range),
    ByteRange {
        /// Lower case.
        name: Vec<u8>,
        unit: String,
        length: u64,
        asks: Vec<RangeAsk>,
    },
    Body {
        length: Option<Range>,
        content: Option<BytesMatcher>,
    },
    Field {
        from: FieldFromSpec,
        name: Vec<u8>,
        present: Option<bool>,
        value: Option<BytesMatcher>,
        facts: Vec<FactPath>,
    },
    Tls(bool),
    Sni(BytesMatcher),
    Anomaly(String),
    FlowState {
        flow: usize,
        states: Vec<String>,
    },
    FlowVar {
        flow: usize,
        var: String,
        int: Option<Range>,
        text: Option<BytesMatcher>,
    },
    Auth {
        state: AuthStateSpec,
        extractor: Option<usize>,
        failure: Option<AuthFailureSpec>,
    },
    RequestCount {
        scope: CountScopeSpec,
        range: Range,
    },
}

/// Names a condition may refer to.
pub(crate) struct CondNames<'a> {
    pub flows: &'a HashMap<String, FlowNames>,
    pub extractors: Option<&'a HashMap<String, usize>>,
    pub params: Option<&'a [String]>,
    pub regex_limit: usize,
}

fn bm(spec: &BytesMatchSpec, n: &CondNames<'_>) -> Result<BytesMatcher, String> {
    BytesMatcher::compile(spec, n.regex_limit)
}

/// Compiles a condition. Errors carry a path suffix relative to the condition.
pub(crate) fn compile_cond(
    spec: &ConditionSpec,
    n: &CondNames<'_>,
) -> Result<Cond, (String, String)> {
    let here = |m: String| (String::new(), m);
    Ok(match spec {
        ConditionSpec::All(v) | ConditionSpec::Any(v) => {
            let key = if matches!(spec, ConditionSpec::All(_)) {
                "all"
            } else {
                "any"
            };
            let mut out = Vec::with_capacity(v.len());
            for (i, c) in v.iter().enumerate() {
                out.push(compile_cond(c, n).map_err(|(p, m)| (format!(".{key}[{i}]{p}"), m))?);
            }
            if key == "all" {
                Cond::All(out)
            } else {
                Cond::Any(out)
            }
        }
        ConditionSpec::Not(c) => Cond::Not(Box::new(
            compile_cond(c, n).map_err(|(p, m)| (format!(".not{p}"), m))?,
        )),
        ConditionSpec::Always(b) => Cond::Always(*b),
        ConditionSpec::Method(m) => Cond::Method(bm(m, n).map_err(here)?),
        ConditionSpec::Target(m) => Cond::Target(bm(m, n).map_err(here)?),
        ConditionSpec::Path(m) => Cond::Path(bm(m, n).map_err(here)?),
        ConditionSpec::Query(m) => Cond::Query(bm(m, n).map_err(here)?),
        ConditionSpec::QueryPresent(b) => Cond::QueryPresent(*b),
        ConditionSpec::Version(m) => Cond::Version(bm(m, n).map_err(here)?),
        ConditionSpec::Header(h) => {
            let name = if h.name_case_sensitive {
                h.name.as_bytes().to_vec()
            } else {
                h.name.as_bytes().to_ascii_lowercase()
            };
            Cond::Header {
                name,
                case_sensitive: h.name_case_sensitive,
                present: h.present,
                value: h
                    .value
                    .as_ref()
                    .map(|v| bm(v, n))
                    .transpose()
                    .map_err(here)?,
                occurrence: h.occurrence,
                count: h.count.as_ref().map(Range::from),
            }
        }
        ConditionSpec::HeaderFacts(h) => {
            if h.equals.is_empty() || h.equals.len() > 16 {
                return Err(here("a value takes 1 to 16 pieces".into()));
            }
            Cond::HeaderFacts {
                list: h.list,
                name: h.name.as_bytes().to_ascii_lowercase(),
                pieces: h
                    .equals
                    .iter()
                    .map(|p| match p {
                        ValuePieceSpec::Literal(l) => Ok(Ok(l.as_bytes().to_vec())),
                        ValuePieceSpec::Fact(f) => FactPath::parse(f).map(Err),
                    })
                    .collect::<Result<_, String>>()
                    .map_err(here)?,
            }
        }
        ConditionSpec::HeaderOrder(o) => Cond::HeaderOrder {
            names: o
                .names
                .iter()
                .map(|l| {
                    if o.case_sensitive {
                        l.as_bytes().to_vec()
                    } else {
                        l.as_bytes().to_ascii_lowercase()
                    }
                })
                .collect(),
            mode: o.mode,
            case_sensitive: o.case_sensitive,
        },
        ConditionSpec::HeaderCount(r) => Cond::HeaderCount(Range::from(r)),
        ConditionSpec::ByteRange(r) => {
            if r.header.0.is_empty() || r.unit.is_empty() || r.asks.is_empty() {
                return Err((
                    ".byte_range".into(),
                    "needs a header, a unit and at least one kind".into(),
                ));
            }
            Cond::ByteRange {
                name: r.header.0.to_ascii_lowercase(),
                unit: r.unit.clone(),
                length: r.length,
                asks: r.asks.clone(),
            }
        }
        ConditionSpec::Body(b) => Cond::Body {
            length: b.length.as_ref().map(Range::from),
            content: b
                .content
                .as_ref()
                .map(|v| bm(v, n))
                .transpose()
                .map_err(here)?,
        },
        ConditionSpec::Field(f) => {
            if f.from == FieldFromSpec::Param {
                let name = String::from_utf8_lossy(f.name.as_bytes()).into_owned();
                match n.params {
                    Some(p) if p.contains(&name) => {}
                    Some(_) => return Err(here(format!("the route has no parameter `{name}`"))),
                    None => return Err(here("only parametric routes have parameters".into())),
                }
            }
            Cond::Field {
                from: f.from,
                name: f.name.as_bytes().to_vec(),
                present: f.present,
                facts: f
                    .fact
                    .iter()
                    .map(|p| FactPath::parse(p))
                    .collect::<Result<_, _>>()
                    .map_err(here)?,
                value: f
                    .value
                    .as_ref()
                    .map(|v| bm(v, n))
                    .transpose()
                    .map_err(here)?,
            }
        }
        ConditionSpec::Tls(b) => Cond::Tls(*b),
        ConditionSpec::Sni(m) => Cond::Sni(bm(m, n).map_err(here)?),
        ConditionSpec::Anomaly(a) => Cond::Anomaly(a.clone()),
        ConditionSpec::FlowState(f) => {
            let fl = n
                .flows
                .get(&f.flow)
                .ok_or_else(|| here(format!("unknown or invisible flow `{}`", f.flow)))?;
            for s in &f.in_states {
                if !fl.states.iter().any(|x| x == s) {
                    return Err(here(format!("flow `{}` has no state `{s}`", f.flow)));
                }
            }
            Cond::FlowState {
                flow: fl.index,
                states: f.in_states.clone(),
            }
        }
        ConditionSpec::FlowVar(f) => {
            let fl = n
                .flows
                .get(&f.flow)
                .ok_or_else(|| here(format!("unknown or invisible flow `{}`", f.flow)))?;
            if !fl.vars.contains(&f.var) {
                return Err(here(format!(
                    "flow `{}` has no variable `{}`",
                    f.flow, f.var
                )));
            }
            Cond::FlowVar {
                flow: fl.index,
                var: f.var.clone(),
                int: f.int.as_ref().map(Range::from),
                text: f
                    .text
                    .as_ref()
                    .map(|v| bm(v, n))
                    .transpose()
                    .map_err(here)?,
            }
        }
        ConditionSpec::Auth(a) => {
            let ex = n
                .extractors
                .ok_or_else(|| here("`auth` conditions are not allowed here".into()))?;
            let extractor = match &a.extractor {
                Some(id) => Some(
                    *ex.get(id)
                        .ok_or_else(|| here(format!("unknown credential extractor `{id}`")))?,
                ),
                None => None,
            };
            if a.failure.is_some() && a.state != AuthStateSpec::Failed {
                return Err(here("`failure` goes with `state: failed`".into()));
            }
            Cond::Auth {
                state: a.state,
                extractor,
                failure: a.failure,
            }
        }
        ConditionSpec::RequestCount(r) => Cond::RequestCount {
            scope: r.scope,
            range: Range {
                min: r.min,
                max: r.max,
            },
        },
    })
}

/// Where an extractor's authentication stands after this request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum AuthPhase {
    /// A verdict was reached (`accepted` says which).
    #[default]
    Done,
    /// A multi-leg exchange continues: the answer carries the challenge.
    Challenge,
    /// The client's token or response was malformed, out of sequence or stale.
    Failed,
}

/// Result of credential extraction for one extractor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuthRecord {
    pub extractor: usize,
    pub accepted: bool,
    pub phase: AuthPhase,
    /// Why, when `phase` is [`AuthPhase::Failed`].
    pub failure: Option<AuthFailureSpec>,
}

/// Request counts this request sees (this request included), by scope; `None` when the
/// profile reads no count of that scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RequestCounts {
    pub session: Option<i64>,
    pub actor: Option<i64>,
    pub decoy: Option<i64>,
}

impl RequestCounts {
    pub(crate) fn get(&self, scope: CountScopeSpec) -> Option<i64> {
        match scope {
            CountScopeSpec::Session => self.session,
            CountScopeSpec::Actor => self.actor,
            CountScopeSpec::Decoy => self.decoy,
        }
    }

    pub(crate) fn set(&mut self, scope: CountScopeSpec, v: i64) {
        match scope {
            CountScopeSpec::Session => self.session = Some(v),
            CountScopeSpec::Actor => self.actor = Some(v),
            CountScopeSpec::Decoy => self.decoy = Some(v),
        }
    }
}

/// What conditions are evaluated against.
pub(crate) struct EvalInput<'a> {
    pub req: &'a RequestParts<'a>,
    pub conn: &'a ConnInfo,
    pub params: &'a [(String, Vec<u8>)],
    pub flows: &'a [FlowInstance],
    pub auth: &'a [AuthRecord],
    pub counts: RequestCounts,
    /// The decoy's persona facts.
    pub facts: &'a serde_json::Value,
}

/// Whether `value` is `pieces`, compared piece by piece: nothing is built from what the
/// client sent.
fn made_of(value: &[u8], pieces: &[Result<Vec<u8>, FactPath>], facts: &serde_json::Value) -> bool {
    let mut rest = value;
    for piece in pieces {
        let fact;
        let expected: &[u8] = match piece {
            Ok(literal) => literal,
            Err(path) => {
                let Some(v) = path.scalar(facts) else {
                    return false;
                };
                fact = v;
                &fact
            }
        };
        let Some(left) = rest.strip_prefix(expected) else {
            return false;
        };
        rest = left;
    }
    rest.is_empty()
}

fn order_matches(actual: &[&[u8]], wanted: &[Vec<u8>], mode: OrderModeSpec) -> bool {
    match mode {
        OrderModeSpec::Exact => {
            actual.len() == wanted.len()
                && actual.iter().zip(wanted).all(|(a, w)| *a == w.as_slice())
        }
        OrderModeSpec::Prefix => {
            actual.len() >= wanted.len()
                && actual.iter().zip(wanted).all(|(a, w)| *a == w.as_slice())
        }
        OrderModeSpec::Subsequence => {
            let mut it = actual.iter();
            wanted.iter().all(|w| it.any(|a| *a == w.as_slice()))
        }
    }
}

impl Cond {
    pub(crate) fn eval(&self, i: &EvalInput<'_>) -> bool {
        match self {
            Cond::All(v) => v.iter().all(|c| c.eval(i)),
            Cond::Any(v) => v.iter().any(|c| c.eval(i)),
            Cond::Not(c) => !c.eval(i),
            Cond::Always(b) => *b,
            Cond::Method(m) => m.matches(&i.req.view.method),
            Cond::Target(m) => m.matches(&i.req.view.target),
            Cond::Path(m) => m.matches(i.req.path),
            Cond::Query(m) => m.matches(i.req.query.unwrap_or(b"")),
            Cond::QueryPresent(b) => i.req.query.is_some() == *b,
            // An HTTP/2 request also meets what is asked of HTTP/1.1 (FORMAT.md §4.4).
            Cond::Version(m) => {
                m.matches(&i.req.view.version) || (i.req.view.is_http2() && m.matches(b"HTTP/1.1"))
            }
            Cond::Header {
                name,
                case_sensitive,
                present,
                value,
                occurrence,
                count,
            } => {
                let values: Vec<&[u8]> = i
                    .req
                    .headers()
                    .filter(|(raw, _, lc)| {
                        if *case_sensitive {
                            *raw == name.as_slice()
                        } else {
                            *lc == name.as_slice()
                        }
                    })
                    .map(|(_, v, _)| v)
                    .collect();
                if let Some(p) = present
                    && values.is_empty() == *p
                {
                    return false;
                }
                if let Some(c) = count
                    && !c.contains_len(values.len())
                {
                    return false;
                }
                match value {
                    None => true,
                    Some(m) => match occurrence {
                        OccurrenceSpec::Any => values.iter().any(|v| m.matches(v)),
                        OccurrenceSpec::First => values.first().is_some_and(|v| m.matches(v)),
                        OccurrenceSpec::Last => values.last().is_some_and(|v| m.matches(v)),
                        OccurrenceSpec::All => {
                            !values.is_empty() && values.iter().all(|v| m.matches(v))
                        }
                    },
                }
            }
            Cond::HeaderFacts { name, pieces, list } => {
                let Some((_, value, _)) = i.req.headers().find(|(_, _, lc)| *lc == name.as_slice())
                else {
                    return false;
                };
                if *list {
                    value
                        .split(|&b| b == b',')
                        .any(|item| made_of(item.trim_ascii(), pieces, i.facts))
                } else {
                    made_of(value, pieces, i.facts)
                }
            }
            Cond::HeaderOrder {
                names,
                mode,
                case_sensitive,
            } => {
                let actual: Vec<&[u8]> = i
                    .req
                    .headers()
                    .map(|(raw, _, lc)| if *case_sensitive { raw } else { lc })
                    .collect();
                order_matches(&actual, names, *mode)
            }
            Cond::HeaderCount(r) => r.contains_len(i.req.view.headers.len()),
            Cond::ByteRange {
                name,
                unit,
                length,
                asks,
            } => i
                .req
                .view
                .headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .and_then(|(_, v)| byte_range(v.trim_ascii(), unit, *length))
                .is_some_and(|(ask, _)| asks.contains(&ask)),
            Cond::Body { length, content } => {
                length.is_none_or(|r| r.contains_u64(i.req.view.body_length))
                    && content.as_ref().is_none_or(|m| m.matches(i.req.body))
            }
            Cond::Field {
                from,
                name,
                present,
                value,
                facts,
            } => {
                let v: Option<&[u8]> = match from {
                    FieldFromSpec::Query => RequestParts::field(i.req.query_params(), name),
                    FieldFromSpec::Form => RequestParts::field(i.req.form(), name),
                    FieldFromSpec::Cookie => RequestParts::field(i.req.cookies(), name),
                    FieldFromSpec::Param => i
                        .params
                        .iter()
                        .find(|(k, _)| k.as_bytes() == name.as_slice())
                        .map(|(_, v)| v.as_slice()),
                };
                if let Some(p) = present
                    && v.is_some() != *p
                {
                    return false;
                }
                if !facts.is_empty()
                    && !v.is_some_and(|v| facts.iter().any(|p| one_of_fact(p.lookup(i.facts), v)))
                {
                    return false;
                }
                match value {
                    None => true,
                    Some(m) => v.is_some_and(|v| m.matches(v)),
                }
            }
            Cond::Tls(b) => i.conn.tls.is_some() == *b,
            Cond::Sni(m) => i
                .conn
                .tls
                .as_ref()
                .and_then(|t| t.sni.as_deref())
                .is_some_and(|s| m.matches(s.as_bytes())),
            Cond::Anomaly(a) => i.req.view.anomalies.iter().any(|x| x == a),
            Cond::FlowState { flow, states } => i
                .flows
                .get(*flow)
                .is_some_and(|f| states.contains(&f.state)),
            Cond::FlowVar {
                flow,
                var,
                int,
                text,
            } => {
                let Some(v) = i.flows.get(*flow).and_then(|f| f.vars.get(var)) else {
                    return false;
                };
                if let Some(r) = int {
                    match v {
                        FlowValue::Int(n) if r.contains(*n) => {}
                        _ => return false,
                    }
                }
                text.as_ref().is_none_or(|m| m.matches(&v.to_bytes()))
            }
            Cond::Auth {
                state,
                extractor,
                failure,
            } => {
                let relevant: Vec<&AuthRecord> = i
                    .auth
                    .iter()
                    .filter(|a| extractor.is_none_or(|e| e == a.extractor))
                    .collect();
                let done = || relevant.iter().filter(|a| a.phase == AuthPhase::Done);
                match state {
                    AuthStateSpec::None => relevant.is_empty(),
                    AuthStateSpec::Accepted => done().any(|a| a.accepted),
                    AuthStateSpec::Rejected => {
                        done().next().is_some() && done().all(|a| !a.accepted)
                    }
                    AuthStateSpec::Challenged => {
                        relevant.iter().any(|a| a.phase == AuthPhase::Challenge)
                    }
                    AuthStateSpec::Failed => relevant.iter().any(|a| {
                        a.phase == AuthPhase::Failed && failure.is_none_or(|f| a.failure == Some(f))
                    }),
                }
            }
            Cond::RequestCount { scope, range } => {
                i.counts.get(*scope).is_some_and(|n| range.contains(n))
            }
        }
    }

    /// Adds the persona facts this condition compares a field with to `out`.
    pub(crate) fn fact_paths<'a>(&'a self, out: &mut Vec<&'a FactPath>) {
        match self {
            Cond::All(v) | Cond::Any(v) => v.iter().for_each(|c| c.fact_paths(out)),
            Cond::Not(c) => c.fact_paths(out),
            Cond::Field { facts, .. } => out.extend(facts),
            _ => {}
        }
    }

    /// Whether evaluating this condition reads the request body.
    pub(crate) fn reads_body(&self) -> bool {
        match self {
            Cond::All(v) | Cond::Any(v) => v.iter().any(Cond::reads_body),
            Cond::Not(c) => c.reads_body(),
            Cond::Body { .. } => true,
            Cond::Field { from, .. } => *from == FieldFromSpec::Form,
            _ => false,
        }
    }

    /// Adds the scopes of the request counts this condition reads to `out`.
    pub(crate) fn count_scopes(&self, out: &mut Vec<CountScopeSpec>) {
        match self {
            Cond::All(v) | Cond::Any(v) => v.iter().for_each(|c| c.count_scopes(out)),
            Cond::Not(c) => c.count_scopes(out),
            Cond::RequestCount { scope, .. } if !out.contains(scope) => {
                out.push(*scope);
            }
            _ => {}
        }
    }
}

/// Whether `value` is the scalar `fact`, or one of the scalars it lists.
fn one_of_fact(fact: Option<&serde_json::Value>, value: &[u8]) -> bool {
    let is = |f: &serde_json::Value| scalar_bytes(f).is_some_and(|f| f == value);
    match fact {
        Some(serde_json::Value::Array(all)) => all.iter().any(is),
        Some(one) => is(one),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lit::ByteLit;

    #[test]
    fn bytes_matcher() {
        let m = BytesMatcher::compile(
            &BytesMatchSpec {
                normalise: vec![NormaliseSpec::PercentDecodeUnreserved],
                case_insensitive: true,
                prefix: Some(ByteLit::from("/OWA/")),
                suffix: Some(ByteLit::from(".aspx")),
                length: Some(RangeSpec {
                    min: Some(5),
                    max: Some(100),
                }),
                ..Default::default()
            },
            1 << 20,
        )
        .expect("compile");
        assert!(m.matches(b"/owa/%41uth/logon.ASPX"));
        assert!(!m.matches(b"/ecp/logon.aspx"));
        let r = BytesMatcher::compile(
            &BytesMatchSpec {
                regex: Some("^/a+b$".into()),
                ..Default::default()
            },
            1 << 20,
        )
        .expect("compile");
        assert!(r.matches(b"/aaab"));
        assert!(!r.matches(b"/b"));
        assert!(
            BytesMatcher::compile(
                &BytesMatchSpec {
                    regex: Some("(".into()),
                    ..Default::default()
                },
                1 << 20
            )
            .is_err()
        );
    }

    #[test]
    fn path_patterns() {
        let p = PathPattern::compile("/owa/{ver}/themes/{file}.css", &[], true).expect("p");
        assert_eq!(
            p.matches(b"/OWA/15.1.2507/themes/main.css"),
            Some(vec![
                ("ver".into(), b"15.1.2507".to_vec()),
                ("file".into(), b"main".to_vec())
            ])
        );
        assert_eq!(p.matches(b"/owa/x/themes/.css"), None);
        let r = PathPattern::compile("/static/{rest*}", &[], false).expect("p");
        assert_eq!(
            r.matches(b"/static/a/b/c"),
            Some(vec![("rest".into(), b"a/b/c".to_vec())])
        );
        assert_eq!(
            r.matches(b"/static/"),
            Some(vec![("rest".into(), Vec::new())])
        );
        assert_eq!(r.matches(b"/static"), None);
        assert!(PathPattern::compile("/a/{x*}/b", &[], false).is_err());
        assert!(PathPattern::compile("/a/{x}{y}", &[], false).is_err());
        assert!(PathPattern::compile("/a/{x}/{x}", &[], false).is_err());
        assert!(PathPattern::compile("a", &[], false).is_err());
        assert!(PathPattern::compile("/a/{", &[], false).is_err());
    }

    #[test]
    fn header_order() {
        let a: Vec<&[u8]> = vec![b"host", b"user-agent", b"accept"];
        assert!(order_matches(
            &a,
            &[b"host".to_vec(), b"accept".to_vec()],
            OrderModeSpec::Subsequence
        ));
        assert!(!order_matches(
            &a,
            &[b"accept".to_vec(), b"host".to_vec()],
            OrderModeSpec::Subsequence
        ));
        assert!(order_matches(
            &a,
            &[b"host".to_vec()],
            OrderModeSpec::Prefix
        ));
        assert!(!order_matches(
            &a,
            &[b"host".to_vec()],
            OrderModeSpec::Exact
        ));
    }
}
