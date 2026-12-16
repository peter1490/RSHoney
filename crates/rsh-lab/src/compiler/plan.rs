//! Probe → route candidates: request keys, generators, emission.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use indexmap::IndexMap;
use rsh_http::ConnPolicy;
use rsh_profile::ByteLit;
use rsh_profile::TemplateSource;
use rsh_profile::spec::{
    BodyFate, BytesMatchSpec, ClassMatchSpec, ConditionSpec, ConnectionSpec, ExactMatchSpec,
    ExactRenderedMatchSpec, FieldCondSpec, FieldFromSpec, MatchSpec, ParametricMatchSpec,
    VariableSpec,
};

use crate::analysis::model::{Analysis, FieldClass, IssueKind, ProbeModel, StateSource};
use crate::capture::model::{Dir, ExpansionRecord, OutcomeKind, Party, ProbeRun};
use crate::capture::view::{CaptureMeta, Captures, RunView};
use crate::compiler::emit::{Emitted, FieldExpr, emit};
use crate::compiler::generate::{
    CANONICAL_HOST_FACT, FactNeed, GenInput, Generated, Namer, Place, RunReq, generate,
};
use crate::compiler::ir::{MsgIr, instantiate};
use crate::compiler::request::{ExchangeView, send_bounds, split_exchanges};
use crate::corpus::TransportKind;

/// Prefix of the reason a probe is skipped (not measured) rather than failed.
pub const NOT_COMPILED: &str = "not compiled: ";

/// Name of the flow that carries connection state.
pub const SESSION_FLOW: &str = "session";

/// A compile error tied to a probe (and a field when there is one).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProbeError {
    pub set: String,
    pub probe: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub message: String,
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.field {
            Some(id) => write!(
                f,
                "{}/{}: field {id}: {}",
                self.set, self.probe, self.message
            ),
            None => write!(f, "{}/{}: {}", self.set, self.probe, self.message),
        }
    }
}

/// A route parameter derived from a probe placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamPlan {
    pub name: String,
    /// Regular expression of the placeholder's alphabet and length.
    pub regex: String,
    /// Value in every run.
    pub values: Vec<Vec<u8>>,
}

/// `validation` of the class rule that keys a request with an empty method or target.
pub const EMPTY_TOKEN_VALIDATION: &str =
    "captured exactly: request line with an empty method or target";

/// How a route is keyed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyPlan {
    Exact {
        method: Vec<u8>,
        target: Vec<u8>,
    },
    /// The request-target held `{{target.host}}` (absolute-form or authority-form): an exact
    /// key whose target is rendered from the `canonical_host` fact when the profile is
    /// instantiated. `parts` are literal bytes (`Some`) and host positions (`None`); `host` is
    /// the reference's value (illustrative persona).
    Rendered {
        method: Vec<u8>,
        parts: Vec<Option<Vec<u8>>>,
        host: String,
    },
    /// The request-target held placeholders: a parametric route constrained to the
    /// placeholders' alphabets and lengths.
    Param {
        method: Vec<u8>,
        path: String,
        query: Option<String>,
        params: Vec<ParamPlan>,
    },
}

impl KeyPlan {
    /// Grouping key: routes with the same id compete for the same requests.
    pub fn id(&self) -> String {
        match self {
            KeyPlan::Exact { method, target } => {
                format!("exact {} {}", hex::encode(method), hex::encode(target))
            }
            KeyPlan::Rendered { method, parts, .. } => format!(
                "rendered {} {}",
                hex::encode(method),
                parts
                    .iter()
                    .map(|p| p.as_ref().map_or_else(|| "{host}".to_owned(), hex::encode))
                    .collect::<Vec<_>>()
                    .join(".")
            ),
            KeyPlan::Param {
                method,
                path,
                query,
                params,
            } => format!(
                "param {} {path} {query:?} {:?}",
                hex::encode(method),
                params
                    .iter()
                    .map(|p| (&p.name, &p.regex))
                    .collect::<Vec<_>>()
            ),
        }
    }

    /// `exact` or `parametric`.
    pub fn tier(&self) -> &'static str {
        match self {
            KeyPlan::Exact { .. } | KeyPlan::Rendered { .. } => "exact",
            KeyPlan::Param { .. } => "parametric",
        }
    }

    /// Persona facts the key reads, with the reference's value.
    pub fn facts(&self) -> Vec<FactNeed> {
        match self {
            KeyPlan::Rendered { host, .. } => vec![FactNeed {
                path: CANONICAL_HOST_FACT.into(),
                value: serde_json::Value::from(host.clone()),
                note: "host name the reference names without reading it from the request".into(),
            }],
            _ => Vec::new(),
        }
    }

    /// Match key and the conditions the parameters impose.
    pub fn matcher(&self) -> (MatchSpec, Vec<ConditionSpec>) {
        match self {
            // A request line with an empty method or target (malformed input) has no exact
            // key: a validated class rule requires that exact method and target instead.
            KeyPlan::Exact { method, target } if method.is_empty() || target.is_empty() => {
                let equals = |b: &[u8]| BytesMatchSpec {
                    equals: Some(ByteLit(b.to_vec())),
                    ..BytesMatchSpec::default()
                };
                (
                    MatchSpec::Class(ClassMatchSpec {
                        validated: true,
                        validation: Some(EMPTY_TOKEN_VALIDATION.into()),
                    }),
                    vec![
                        ConditionSpec::Method(equals(method)),
                        ConditionSpec::Target(equals(target)),
                    ],
                )
            }
            KeyPlan::Exact { method, target } => (
                MatchSpec::Exact(ExactMatchSpec {
                    method: ByteLit(method.clone()),
                    target: ByteLit(target.clone()),
                }),
                Vec::new(),
            ),
            KeyPlan::Rendered { method, parts, .. } => (
                MatchSpec::ExactRendered(ExactRenderedMatchSpec {
                    method: ByteLit(method.clone()),
                    target: rendered_target(parts),
                }),
                Vec::new(),
            ),
            KeyPlan::Param {
                method,
                path,
                query,
                params,
            } => {
                let conds = params
                    .iter()
                    .map(|p| {
                        ConditionSpec::Field(FieldCondSpec {
                            from: FieldFromSpec::Param,
                            name: ByteLit(p.name.as_bytes().to_vec()),
                            present: None,
                            value: Some(BytesMatchSpec {
                                regex: Some(p.regex.clone()),
                                ..BytesMatchSpec::default()
                            }),
                        })
                    })
                    .collect();
                (
                    MatchSpec::Parametric(ParametricMatchSpec {
                        method: Some(BytesMatchSpec {
                            equals: Some(ByteLit(method.clone())),
                            ..BytesMatchSpec::default()
                        }),
                        path: path.clone(),
                        normalise: Vec::new(),
                        case_insensitive: false,
                        query: query.as_ref().map(|q| BytesMatchSpec {
                            regex: Some(q.clone()),
                            ..BytesMatchSpec::default()
                        }),
                    }),
                    conds,
                )
            }
        }
    }
}

/// A probe prepared for compilation.
pub struct ProbeIr<'a> {
    pub src: usize,
    pub set: String,
    pub model: &'a ProbeModel,
    /// Runs, exemplar first.
    pub runs: Vec<&'a RunView>,
    /// Requests of every run.
    pub exchanges: Vec<Vec<ExchangeView>>,
    /// Exemplar response messages, in connection order.
    pub msgs: Vec<MsgIr>,
    pub meta: &'a CaptureMeta,
    pub keys: Vec<KeyPlan>,
    pub fates: Vec<ConnectionSpec>,
    /// Shortest observed time from the last response byte to the server's FIN, when the server
    /// closed an idle kept-alive connection (µs).
    pub idle_gap_us: Option<u64>,
    /// Exchanges the reference processed (later ones were never read).
    pub reachable: usize,
    /// Exchanges the reference answered on the head, before the body arrived, with what
    /// became of the body.
    pub early: Vec<Option<BodyFate>>,
}

impl ProbeIr<'_> {
    /// Member label `<set>/<probe>#<exchange>`.
    pub fn member(&self, k: usize) -> String {
        format!("{}/{}#{k}", self.set, self.model.probe)
    }
}

fn regex_bytes(b: &[u8]) -> String {
    let mut s = String::new();
    for &c in b {
        if c.is_ascii_alphanumeric() {
            s.push(char::from(c));
        } else {
            s.push_str(&format!("\\x{c:02X}"));
        }
    }
    s
}

fn placeholder_regex(expr: &str) -> Option<String> {
    let spec = expr.strip_prefix("rand.")?;
    let spec = spec.split('#').next().unwrap_or(spec);
    let (kind, len) = spec.split_once(':')?;
    let n: usize = len.parse().ok()?;
    let class = match kind {
        "alnum" => "[A-Za-z0-9]",
        "hex" => "[0-9a-f]",
        "digits" => "[0-9]",
        _ => return None,
    };
    Some(format!("{class}{{{n}}}"))
}

/// Path and query ranges of a request-target (absolute-form authority skipped).
fn split_offsets(t: &[u8]) -> (Range<usize>, Option<Range<usize>>) {
    let mut start = 0usize;
    for scheme in [&b"http://"[..], b"https://"] {
        if t.len() >= scheme.len()
            && t.get(..scheme.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
        {
            let after = scheme.len();
            let rest = t.get(after..).unwrap_or(&[]);
            let end = rest
                .iter()
                .position(|&c| c == b'/' || c == b'?')
                .unwrap_or(rest.len());
            start = after + end;
            break;
        }
    }
    match t
        .get(start..)
        .and_then(|r| r.iter().position(|&c| c == b'?'))
    {
        Some(q) => (start..start + q, Some(start + q + 1..t.len())),
        None => (start..t.len(), None),
    }
}

fn inside(r: &Range<usize>, outer: &Range<usize>) -> bool {
    outer.start <= r.start && r.end <= outer.end
}

fn exp_range(e: &ExpansionRecord) -> Range<usize> {
    let a = usize::try_from(e.off).unwrap_or(usize::MAX);
    a..a.saturating_add(usize::try_from(e.len).unwrap_or(0))
}

fn overlaps(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

/// Expansions inside the target of exchange `e` of `run`, relative to the target, in order.
fn target_expansions<'r>(
    run: &'r RunView,
    e: &ExchangeView,
) -> Result<Vec<(Range<usize>, &'r ExpansionRecord)>, String> {
    let mut out = Vec::new();
    for x in &run.run.expansions {
        let r = exp_range(x);
        if r.is_empty() {
            continue;
        }
        if overlaps(&r, &e.method_span) {
            return Err(format!("placeholder {} in the request method", x.expr));
        }
        if overlaps(&r, &e.target_span) {
            if !inside(&r, &e.target_span) {
                return Err(format!(
                    "placeholder {} straddles the request-target",
                    x.expr
                ));
            }
            out.push((
                r.start - e.target_span.start..r.end - e.target_span.start,
                x,
            ));
        }
    }
    out.sort_by_key(|(r, _)| r.start);
    Ok(out)
}

/// Template of a rendered target: literal parts as bytes (no interpolation), host positions as
/// `${fact.canonical_host}`.
pub fn rendered_target(parts: &[Option<Vec<u8>>]) -> TemplateSource {
    TemplateSource::Parts(
        parts
            .iter()
            .map(|p| match p {
                Some(b) => TemplateSource::Bytes(b.clone()),
                None => TemplateSource::Text(format!("${{fact.{CANONICAL_HOST_FACT}}}")),
            })
            .collect(),
    )
}

/// The rendered key of a target whose only placeholders are `{{target.host}}`, or `None` when
/// it holds another placeholder.
fn rendered_key(
    runs: &[&RunView],
    exchanges: &[Vec<ExchangeView>],
    k: usize,
    exps0: &[(Range<usize>, &ExpansionRecord)],
    target0: &[u8],
    method: &[u8],
) -> Result<Option<KeyPlan>, String> {
    if exps0.iter().any(|(_, x)| x.expr != "target.host") {
        return Ok(None);
    }
    let mut parts: Vec<Option<Vec<u8>>> = Vec::new();
    let mut pos = 0usize;
    let mut host: Option<Vec<u8>> = None;
    for (r, _) in exps0 {
        if r.start > pos {
            parts.push(Some(target0.get(pos..r.start).unwrap_or(&[]).to_vec()));
        }
        parts.push(None);
        let v = target0.get(r.clone()).unwrap_or(&[]).to_vec();
        if host.as_ref().is_some_and(|h| *h != v) {
            return Err("{{target.host}} has two values in one request-target".into());
        }
        host = Some(v);
        pos = r.end;
    }
    if pos < target0.len() {
        parts.push(Some(target0.get(pos..).unwrap_or(&[]).to_vec()));
    }
    let Some(host) = host else { return Ok(None) };
    // Every run sends the same method and the same target around the same host.
    for (r, ex) in runs.iter().zip(exchanges) {
        let Some(e) = ex.get(k) else {
            return Err(format!("run {} has fewer requests", r.run.run));
        };
        let mut rebuilt = Vec::new();
        for p in &parts {
            rebuilt.extend_from_slice(p.as_deref().unwrap_or(&host));
        }
        if e.view.method.as_ref() != method || e.view.target.as_ref() != rebuilt.as_slice() {
            return Err(format!(
                "request {k} differs between runs around {{{{target.host}}}} (run {})",
                r.run.run
            ));
        }
    }
    let host = String::from_utf8(host).map_err(|_| "target host value is not text".to_owned())?;
    Ok(Some(KeyPlan::Rendered {
        method: method.to_vec(),
        parts,
        host,
    }))
}

fn build_key(
    runs: &[&RunView],
    exchanges: &[Vec<ExchangeView>],
    k: usize,
) -> Result<KeyPlan, String> {
    let (Some(r0), Some(e0)) = (runs.first(), exchanges.first().and_then(|v| v.get(k))) else {
        return Err("no exemplar request".into());
    };
    let exps0 = target_expansions(r0, e0)?;
    let method = e0.view.method.to_vec();
    let target0 = e0.view.target.to_vec();
    if let Some(key) = rendered_key(runs, exchanges, k, &exps0, &target0, &method)? {
        return Ok(key);
    }
    if exps0.is_empty() {
        for (r, ex) in runs.iter().zip(exchanges) {
            let Some(e) = ex.get(k) else {
                return Err(format!("run {} has fewer requests", r.run.run));
            };
            if e.view.method != e0.view.method || e.view.target != e0.view.target {
                return Err(format!(
                    "request {k} differs between runs without a placeholder (run {})",
                    r.run.run
                ));
            }
        }
        return Ok(KeyPlan::Exact {
            method,
            target: target0,
        });
    }
    let (path_r, query_r) = split_offsets(&target0);
    // Literal pieces between expansions.
    let mut lits: Vec<Range<usize>> = Vec::new();
    let mut pos = 0usize;
    for (r, _) in &exps0 {
        lits.push(pos..r.start);
        pos = r.end;
    }
    lits.push(pos..target0.len());
    let mut path = String::new();
    let mut query = String::new();
    let mut params = Vec::new();
    let mut seg_has_param = false;
    let push_lit = |path: &mut String,
                    query: &mut String,
                    seg_has_param: &mut bool,
                    r: &Range<usize>|
     -> Result<(), String> {
        for i in r.clone() {
            let c = target0.get(i).copied().unwrap_or(0);
            if inside(&(i..i + 1), &path_r) {
                if c == b'{' || c == b'}' || !c.is_ascii() || c.is_ascii_control() {
                    return Err(format!(
                        "path byte 0x{c:02x} next to a placeholder has no pattern form"
                    ));
                }
                if c == b'/' {
                    *seg_has_param = false;
                }
                path.push(char::from(c));
            } else if query_r.as_ref().is_some_and(|q| inside(&(i..i + 1), q)) {
                query.push_str(&regex_bytes(&[c]));
            } else if path_r.start > i {
                // Scheme and authority of an absolute-form target: not part of the path.
            }
        }
        Ok(())
    };
    for (i, (r, x)) in exps0.iter().enumerate() {
        if let Some(l) = lits.get(i) {
            push_lit(&mut path, &mut query, &mut seg_has_param, l)?;
        }
        let re = placeholder_regex(&x.expr).ok_or_else(|| {
            format!(
                "placeholder {} in the request-target has no route pattern",
                x.expr
            )
        })?;
        if inside(r, &path_r) {
            if seg_has_param {
                return Err("two placeholders in one path segment".into());
            }
            seg_has_param = true;
            let name = format!("p{}", params.len());
            path.push_str(&format!("{{{name}}}"));
            params.push(ParamPlan {
                name,
                regex: format!("^{re}$"),
                values: Vec::new(),
            });
        } else if query_r.as_ref().is_some_and(|q| inside(r, q)) {
            query.push_str(&format!("(?:{re})"));
        } else {
            return Err(format!(
                "placeholder {} in the authority of an absolute-form target",
                x.expr
            ));
        }
    }
    if let Some(l) = lits.last() {
        push_lit(&mut path, &mut query, &mut seg_has_param, l)?;
    }
    if path.is_empty() {
        return Err("empty path in a parametric target".into());
    }
    // Values per run, and consistency of the literal parts.
    for (r, ex) in runs.iter().zip(exchanges) {
        let Some(e) = ex.get(k) else {
            return Err(format!("run {} has fewer requests", r.run.run));
        };
        if e.view.method.as_ref() != method.as_slice() {
            return Err(format!("request {k} method differs in run {}", r.run.run));
        }
        let xs = target_expansions(r, e)?;
        if xs.len() != exps0.len() || xs.iter().zip(&exps0).any(|(a, b)| a.1.expr != b.1.expr) {
            return Err(format!(
                "placeholders of request {k} differ in run {}",
                r.run.run
            ));
        }
        let mut rebuilt = Vec::new();
        let mut path_i = 0usize;
        for (i, (xr, _)) in xs.iter().enumerate() {
            rebuilt.extend_from_slice(
                lits.get(i)
                    .and_then(|l| target0.get(l.clone()))
                    .unwrap_or(&[]),
            );
            let v = e.view.target.get(xr.clone()).unwrap_or(&[]).to_vec();
            rebuilt.extend_from_slice(&v);
            if exps0.get(i).is_some_and(|(r0x, _)| inside(r0x, &path_r)) {
                if let Some(p) = params.get_mut(path_i) {
                    p.values.push(v);
                }
                path_i += 1;
            }
        }
        rebuilt.extend_from_slice(
            lits.last()
                .and_then(|l| target0.get(l.clone()))
                .unwrap_or(&[]),
        );
        if rebuilt != e.view.target.as_ref() {
            return Err(format!(
                "literal parts of request {k} differ in run {}",
                r.run.run
            ));
        }
    }
    Ok(KeyPlan::Param {
        method,
        path,
        query: query_r.map(|_| format!("(?-u)^{query}$")),
        params,
    })
}

/// Prepares one probe. Errors name the probe (and field).
/// Microseconds from the last received chunk to the server's FIN, when the server closed the
/// connection after the client's last write.
pub(crate) fn idle_gap_us(run: &ProbeRun) -> Option<u64> {
    if run.outcome.kind != OutcomeKind::Fin || run.outcome.by != Party::Server {
        return None;
    }
    let last_rx = run
        .events
        .iter()
        .filter(|e| e.dir == Dir::Rx)
        .map(|e| e.t_us)
        .max()?;
    let last_tx = run
        .events
        .iter()
        .filter(|e| e.dir == Dir::Tx)
        .map(|e| e.t_us)
        .max()
        .unwrap_or(0);
    (last_tx <= last_rx).then(|| run.outcome.t_us.saturating_sub(last_rx))
}

/// Every byte the client sent forms complete requests, bodies included (a declared
/// `Content-Length` is fully sent).
pub(crate) fn requests_complete(r: &RunView, ex: &[ExchangeView]) -> bool {
    ex.last().is_some_and(|e| e.tx.end == r.tx.len())
        && ex.iter().all(|e| {
            e.parsed
                && e.view
                    .headers
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(b"content-length"))
                    .all(|(_, v)| {
                        std::str::from_utf8(v)
                            .ok()
                            .and_then(|t| t.trim().parse::<usize>().ok())
                            .is_some_and(|n| e.view.body.len() >= n)
                    })
        })
}

/// `idle_close_us`: a server close later than this after the last response is an idle timeout.
pub fn prepare<'a>(
    src: usize,
    an: &'a Analysis,
    caps: &'a Captures,
    model: &'a ProbeModel,
    idle_close_us: u64,
) -> Result<ProbeIr<'a>, Vec<ProbeError>> {
    let set = an.corpus.set.clone();
    let err = |field: Option<String>, message: String| ProbeError {
        set: set.clone(),
        probe: model.probe.clone(),
        field,
        message,
    };
    if model.transport != TransportKind::Tcp {
        return Err(vec![err(
            None,
            format!(
                "{NOT_COMPILED}transport {} (HTTP over TCP only)",
                model.transport
            ),
        )]);
    }
    // Raw TCP to a TLS port (the corpus speaks TLS to that service, or the target names an
    // SNI for it): TLS bytes, not HTTP.
    let tls_service = an
        .probes
        .iter()
        .any(|p| p.service == model.service && p.transport == TransportKind::Tls)
        || caps.meta.iter().any(|m| {
            m.target
                .services
                .get(&model.service)
                .is_some_and(|s| s.sni.is_some())
        });
    if tls_service {
        return Err(vec![err(
            None,
            format!(
                "{NOT_COMPILED}raw TCP to TLS service {} (HTTP over TCP only)",
                model.service
            ),
        )]);
    }
    // A probe without a `recv` step observes no response: silence is not shown.
    if model.responses.is_empty()
        && caps
            .runs_of(&model.probe)
            .iter()
            .all(|r| r.run.steps.iter().all(|s| s.kind != "recv"))
    {
        return Err(vec![err(
            None,
            format!("{NOT_COMPILED}the probe has no recv step, so no response is observed"),
        )]);
    }
    let mut errs: Vec<ProbeError> = an
        .issues
        .iter()
        .filter(|i| i.probe == model.probe && i.explained.is_none())
        .filter(|i| i.kind != IssueKind::UnclassifiedField)
        .map(|i| {
            err(
                i.field.clone(),
                format!("unexplained {}: {}", i.kind, i.reason),
            )
        })
        .collect();
    let runs = caps.runs_of(&model.probe);
    let Some(r0) = runs.first().copied() else {
        return Err(vec![err(None, "no reference run".into())]);
    };
    let Some(meta) = caps.meta.get(r0.capture) else {
        return Err(vec![err(None, "exemplar capture missing".into())]);
    };
    let policy = ConnPolicy::default();
    let exchanges: Vec<Vec<ExchangeView>> = runs
        .iter()
        .map(|r| split_exchanges(&r.tx, &send_bounds(&r.run), &policy).0)
        .collect();
    let n_ex = exchanges.first().map_or(0, Vec::len);
    if exchanges.iter().any(|e| e.len() != n_ex) {
        errs.push(err(
            None,
            "runs do not send the same number of requests".into(),
        ));
    }
    let mut msgs = Vec::new();
    for rm in &model.responses {
        match instantiate(an, rm, r0) {
            Ok(m) => msgs.extend(m),
            Err(e) => errs.push(err(None, e)),
        }
    }
    if msgs.len() > n_ex {
        errs.push(err(
            None,
            format!(
                "{} response messages for {n_ex} requests (interim 1xx responses or unsolicited data have no runtime form)",
                msgs.len()
            ),
        ));
    }
    // The engine hands a request to the runtime once it is complete, unless a route answers
    // on the head (`before_body`): a reference that answers after the head and before the
    // client has sent the body compiles to such a route. An answer before the head is
    // complete has no runtime form.
    let mut early = vec![false; n_ex];
    for (k, m) in msgs.iter().enumerate() {
        let mut seen = [false; 2];
        for (r, ex) in runs.iter().zip(&exchanges) {
            let Some(e) = ex.get(k) else { continue };
            match answered_early(r, e, m.step) {
                Early::No => seen[0] = true,
                Early::AfterHead => seen[1] = true,
                Early::BeforeHead => {
                    errs.push(err(
                        None,
                        format!(
                            "request {k}: the reference answers before the request head is complete (no runtime form)"
                        ),
                    ));
                    break;
                }
            }
        }
        match seen {
            [true, true] => errs.push(err(
                None,
                format!("request {k}: the reference answers before the body in some runs only"),
            )),
            [_, e] => {
                if let Some(slot) = early.get_mut(k) {
                    *slot = e;
                }
            }
        }
    }
    let mut keys = Vec::new();
    for k in 0..n_ex {
        match build_key(&runs, &exchanges, k) {
            Ok(key) => keys.push(key),
            Err(e) => errs.push(err(None, e)),
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    // Which exchanges the reference processed, and the connection fate after each.
    let server_closed = matches!(model.outcome.kind, OutcomeKind::Fin | OutcomeKind::Rst)
        && model.outcome.by == Party::Server;
    // A FIN long after the last response byte, in every run, with every request fully sent,
    // is the idle timeout of a connection kept alive: the route keeps the connection and the
    // connection policy closes it.
    let idle_gaps: Vec<Option<u64>> = runs
        .iter()
        .zip(&exchanges)
        .map(|(r, ex)| {
            requests_complete(r, ex)
                .then(|| idle_gap_us(&r.run))
                .flatten()
        })
        .collect();
    let idle_close = server_closed
        && model.outcome.kind == OutcomeKind::Fin
        && !idle_gaps.is_empty()
        && idle_gaps
            .iter()
            .all(|g| g.is_some_and(|g| g > idle_close_us));
    let idle_gap = if idle_close {
        idle_gaps.iter().flatten().copied().min()
    } else {
        None
    };
    let reachable = if server_closed {
        msgs.len().max(1).min(n_ex)
    } else {
        n_ex
    };
    let mut fates = vec![ConnectionSpec::KeepAlive; n_ex];
    if server_closed && !idle_close && reachable > 0 {
        let fate = if model.outcome.kind == OutcomeKind::Rst {
            ConnectionSpec::Reset
        } else {
            ConnectionSpec::Close
        };
        if let Some(f) = fates.get_mut(reachable - 1) {
            *f = fate;
        }
    }
    if n_ex == 0 {
        return Err(vec![err(
            None,
            "the probe sends no complete request".into(),
        )]);
    }
    // What became of the body of an early answer: a server that closes after the exchange
    // either closes before the client sends the rest (`ignore`) or once it has (`drain`).
    let mut fates_of_body: Vec<Option<BodyFate>> = vec![None; n_ex];
    for (k, slot) in fates_of_body.iter_mut().enumerate() {
        if !early.get(k).copied().unwrap_or(false) {
            continue;
        }
        if !matches!(
            fates.get(k),
            Some(ConnectionSpec::Close | ConnectionSpec::Reset)
        ) {
            *slot = Some(BodyFate::Drain);
            continue;
        }
        let mut seen = [false; 2];
        for (r, ex) in runs.iter().zip(&exchanges) {
            let Some(sent) = ex.get(k).and_then(|e| rest_sent_at(r, e)) else {
                continue;
            };
            seen[usize::from(r.run.outcome.t_us >= sent)] = true;
        }
        // A server that waits for the body never closes before the body is sent: one run
        // where it did proves `ignore`, and runs where its close came later only show a close
        // delayed past the client's send (a loaded host), not a wait.
        *slot = Some(if seen[0] {
            BodyFate::Ignore
        } else {
            BodyFate::Drain
        });
    }
    // An early route is selected on the head: its request features are those of an empty body.
    let mut exchanges = exchanges;
    for ex in &mut exchanges {
        for (e, _) in ex.iter_mut().zip(&early).filter(|(_, e)| **e) {
            e.view.body = bytes::Bytes::new();
            e.view.body_length = 0;
        }
    }
    Ok(ProbeIr {
        src,
        set,
        model,
        runs,
        exchanges,
        msgs,
        meta,
        keys,
        fates,
        idle_gap_us: idle_gap,
        reachable,
        early: fates_of_body,
    })
}

/// When the client started sending the last byte of request `e` (µs from connection start).
fn rest_sent_at(r: &RunView, e: &ExchangeView) -> Option<u64> {
    let last = e.tx.end.checked_sub(1)?;
    r.run.steps.iter().find_map(|s| {
        let [a, b] = s.tx?;
        let (a, b) = (
            usize::try_from(a).unwrap_or(usize::MAX),
            usize::try_from(b).unwrap_or(usize::MAX),
        );
        (a <= last && last < b).then_some(s.t_start_us)
    })
}

/// When the reference answered a request, relative to the client's sending of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Early {
    /// After the whole request was sent (or in the same send burst).
    No,
    /// After the head was sent, before the rest of the body.
    AfterHead,
    /// Before the head was complete.
    BeforeHead,
}

/// Classifies the answer received at step `answer_step` to the request `e` of run `r`.
fn answered_early(r: &RunView, e: &ExchangeView, answer_step: usize) -> Early {
    let step_of = |off: usize| {
        r.run.steps.iter().find_map(|s| {
            let [a, b] = s.tx?;
            let (a, b) = (
                usize::try_from(a).unwrap_or(usize::MAX),
                usize::try_from(b).unwrap_or(usize::MAX),
            );
            (a <= off && off < b).then_some(s.index)
        })
    };
    let last = e.tx.end.saturating_sub(1);
    if step_of(last).is_none_or(|s| s < answer_step) {
        return Early::No;
    }
    let bytes = r.tx.get(e.tx.clone()).unwrap_or(&[]);
    let head_len = [&b"\r\n\r\n"[..], b"\n\n", b"\n\r\n"]
        .iter()
        .filter_map(|t| crate::util::find(bytes, t).map(|i| i.saturating_add(t.len())))
        .min()
        .unwrap_or(bytes.len());
    let head_last = e.tx.start.saturating_add(head_len).saturating_sub(1);
    if step_of(head_last).is_some_and(|s| s < answer_step) {
        Early::AfterHead
    } else {
        Early::BeforeHead
    }
}

/// A route before identifiers, conditions and generalisation.
#[derive(Clone, Debug)]
pub struct Cand {
    /// Index into the prepared probes.
    pub probe: usize,
    pub exchange: usize,
    pub key: KeyPlan,
    pub latency: String,
    pub vars: IndexMap<String, VariableSpec>,
    pub profile_vars: Vec<(String, VariableSpec)>,
    pub facts: Vec<FactNeed>,
    /// Flow events this route emits, with the `set` actions they carry (var, template).
    pub sets: Vec<(String, String, String)>,
    pub emitted: Emitted,
    pub exprs: HashMap<String, FieldExpr>,
    /// The reference answered on the head, before the body arrived (`before_body`).
    pub before_body: Option<BodyFate>,
}

fn place_of(segment: &str) -> Place {
    if segment.ends_with("/status") {
        Place::Status
    } else if segment.contains("/h/") || segment.ends_with("/eoh") {
        Place::Header
    } else {
        Place::Body
    }
}

/// Latency class identifier of a route class.
pub fn latency_class(route_class: &str) -> String {
    let mut s: String = route_class
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if !s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) {
        s.insert(0, 'c');
    }
    s.truncate(120);
    s
}

/// Field ids that a later field echoes.
pub fn echo_sources(an: &Analysis) -> HashSet<String> {
    an.fields
        .iter()
        .filter_map(|f| match &f.class {
            FieldClass::State {
                source: StateSource::Echo { field },
            } => Some(field.clone()),
            _ => None,
        })
        .collect()
}

/// Shared counters across the compile (flow variables and promoted variables).
#[derive(Debug, Default)]
pub struct Globals {
    pub echo_vars: usize,
    pub promoted: usize,
    /// Expression of every generated field, by (source, field id).
    pub exprs: HashMap<(usize, String), String>,
    /// Flow variables to declare.
    pub flow_vars: Vec<String>,
}

/// Generates and emits the candidates of one probe.
pub async fn cands_of(
    pi: usize,
    p: &ProbeIr<'_>,
    an: &Analysis,
    echo_src: &HashSet<String>,
    inline_max: usize,
    g: &mut Globals,
) -> Result<Vec<Cand>, Vec<ProbeError>> {
    let mut out = Vec::new();
    let mut errs = Vec::new();
    let err = |field: Option<String>, message: String| ProbeError {
        set: p.set.clone(),
        probe: p.model.probe.clone(),
        field,
        message,
    };
    let Some(r0) = p.runs.first() else {
        return Err(vec![err(None, "no run".into())]);
    };
    // Field id → exchange index.
    let mut field_ex: HashMap<String, usize> = HashMap::new();
    for (k, m) in p.msgs.iter().enumerate() {
        for id in m.field_ids() {
            field_ex.insert(id.to_owned(), k);
        }
    }
    let mut pending_sets: Vec<(usize, String, String, String)> = Vec::new();
    for k in 0..p.reachable {
        let Some(key) = p.keys.get(k).cloned() else {
            continue;
        };
        let msg = p.msgs.get(k);
        let params: Vec<Vec<(String, Vec<u8>)>> = (0..p.runs.len())
            .map(|ri| match &key {
                KeyPlan::Param { params, .. } => params
                    .iter()
                    .filter_map(|pp| pp.values.get(ri).map(|v| (pp.name.clone(), v.clone())))
                    .collect(),
                KeyPlan::Exact { .. } | KeyPlan::Rendered { .. } => Vec::new(),
            })
            .collect();
        let reqs: Vec<RunReq<'_>> = p
            .runs
            .iter()
            .zip(&p.exchanges)
            .zip(&params)
            .filter_map(|((r, ex), pr)| {
                ex.get(k).map(|e| RunReq {
                    run: r,
                    exchange: e,
                    params: pr,
                })
            })
            .collect();
        let mut namer = Namer::default();
        let mut exprs: HashMap<String, FieldExpr> = HashMap::new();
        let mut vars = IndexMap::new();
        let mut profile_vars = Vec::new();
        let mut facts = key.facts();
        let mut ok = true;
        if let Some(m) = msg {
            for part in m.parts() {
                let Some(id) = &part.field else { continue };
                let Some(f) = an.field(id) else {
                    errs.push(err(Some(id.clone()), "unknown field".into()));
                    ok = false;
                    continue;
                };
                let value = r0.rx.get(part.range.clone()).unwrap_or(&[]);
                let input = GenInput {
                    field: f,
                    place: place_of(&f.segment),
                    exemplar_value: value,
                    target: &p.meta.target,
                    runs: &reqs,
                };
                let promote = echo_src.contains(id);
                let mut pnamer = Namer::default();
                let gen_res = if promote {
                    generate(&input, &mut pnamer).await
                } else {
                    generate(&input, &mut namer).await
                };
                match gen_res {
                    Ok(Generated::Expr {
                        mut expr,
                        route_vars,
                        facts: fs,
                        note,
                    }) => {
                        if promote {
                            g.promoted += 1;
                            let prefix = format!("s{}_", g.promoted);
                            for (n, mut spec) in route_vars {
                                if let Some(rsh_profile::TemplateSource::Text(t)) =
                                    &mut spec.template
                                {
                                    *t = t.replace("${v", &format!("${{{prefix}v"));
                                }
                                profile_vars.push((format!("{prefix}{n}"), spec));
                            }
                            if expr.starts_with('v') {
                                expr = format!("{prefix}{expr}");
                            }
                        } else {
                            vars.extend(route_vars);
                        }
                        facts.extend(fs);
                        g.exprs.insert((p.src, id.clone()), expr.clone());
                        exprs.insert(
                            id.clone(),
                            FieldExpr {
                                expr: Some(expr),
                                class: note,
                            },
                        );
                    }
                    Ok(Generated::ChunkLength) => {
                        exprs.insert(
                            id.clone(),
                            FieldExpr {
                                expr: None,
                                class: "chunk size".into(),
                            },
                        );
                    }
                    Ok(Generated::Echo { source }) => {
                        let src_ex = field_ex.get(&source).copied();
                        let src_expr = g.exprs.get(&(p.src, source.clone())).cloned();
                        match (src_ex, src_expr) {
                            (Some(se), Some(e)) if se == k => {
                                exprs.insert(
                                    id.clone(),
                                    FieldExpr {
                                        expr: Some(e),
                                        class: format!("same value as {source}"),
                                    },
                                );
                            }
                            (Some(se), Some(e)) if se < k => {
                                g.echo_vars += 1;
                                let var = format!("e{}", g.echo_vars);
                                let event = format!("set-{var}");
                                g.flow_vars.push(var.clone());
                                pending_sets.push((se, event, var.clone(), format!("${{{e}}}")));
                                exprs.insert(
                                    id.clone(),
                                    FieldExpr {
                                        expr: Some(format!("flow.{SESSION_FLOW}.vars.{var}")),
                                        class: format!(
                                            "state: value issued by {source} earlier in the session"
                                        ),
                                    },
                                );
                            }
                            _ => {
                                errs.push(err(
                                    Some(id.clone()),
                                    format!("echo of {source}, which is not an earlier generated field of this connection"),
                                ));
                                ok = false;
                            }
                        }
                    }
                    Err(e) => {
                        errs.push(err(Some(id.clone()), e));
                        ok = false;
                    }
                }
            }
        }
        if !ok {
            continue;
        }
        let fate = p.fates.get(k).cloned().unwrap_or_default();
        match emit(msg, &r0.rx, &exprs, inline_max, fate) {
            Ok(emitted) => out.push(Cand {
                probe: pi,
                exchange: k,
                key,
                latency: latency_class(&p.model.route_class),
                vars,
                profile_vars,
                facts,
                sets: Vec::new(),
                emitted,
                exprs,
                before_body: p.early.get(k).copied().flatten(),
            }),
            Err(e) => errs.push(err(None, format!("request {k}: {e}"))),
        }
    }
    for (se, event, var, value) in pending_sets {
        match out.iter_mut().find(|c| c.exchange == se) {
            Some(c) => c.sets.push((event, var, value)),
            None => errs.push(err(
                None,
                format!("the request that issues {var} was not compiled"),
            )),
        }
    }
    if errs.is_empty() { Ok(out) } else { Err(errs) }
}

/// A condition that holds for one request view.
#[derive(Clone, Debug, PartialEq)]
pub struct Feature {
    pub cond: ConditionSpec,
    /// Sort rank (simpler first).
    pub rank: u8,
    pub label: String,
    /// For a header-presence feature: the header's value as the request holds it, so that a
    /// value condition of another route (a pattern in particular) can be evaluated on it.
    pub header_value: Option<Vec<u8>>,
}

/// Request features usable to tell routes with the same key apart: version, anomalies,
/// header presence and value, body. Values that hold placeholder expansions are excluded.
/// A pattern for a header value that holds placeholder expansions: its literal bytes, with
/// `.*` for each expansion, so it holds whatever the placeholders expand to. `None` when the
/// value is only expansions (no literal byte to tell it by) or an expansion crosses its edge.
fn value_pattern(run: &RunView, from: usize, v: &[u8]) -> Option<String> {
    if v.is_empty() {
        return None;
    }
    let tail = run.tx.get(from..)?;
    let start = from.checked_add(crate::util::find(tail, v)?)?;
    let end = start.checked_add(v.len())?;
    let mut exps: Vec<Range<usize>> = run
        .run
        .expansions
        .iter()
        .map(exp_range)
        .filter(|x| overlaps(x, &(start..end)))
        .collect();
    exps.sort_by_key(|x| x.start);
    if exps.iter().any(|x| x.start < start || x.end > end) {
        return None;
    }
    let mut re = String::from("(?-u)^");
    let mut pos = start;
    let mut literal = 0usize;
    for x in &exps {
        let lit = run.tx.get(pos..x.start)?;
        literal += lit.len();
        re.push_str(&regex_bytes(lit));
        re.push_str(".*");
        pos = x.end;
    }
    let lit = run.tx.get(pos..end)?;
    literal += lit.len();
    re.push_str(&regex_bytes(lit));
    re.push('$');
    (literal > 0).then_some(re)
}

pub fn features(e: &ExchangeView, run: &RunView) -> Vec<Feature> {
    let mut out = Vec::new();
    let tainted = |span: Option<Range<usize>>| {
        span.is_some_and(|s| {
            run.run
                .expansions
                .iter()
                .any(|x| overlaps(&exp_range(x), &s))
        })
    };
    out.push(Feature {
        cond: ConditionSpec::Version(BytesMatchSpec {
            equals: Some(ByteLit(e.view.version.to_vec())),
            ..BytesMatchSpec::default()
        }),
        rank: 0,
        label: format!("version {}", String::from_utf8_lossy(&e.view.version)),
        header_value: None,
    });
    for a in &e.view.anomalies {
        out.push(Feature {
            cond: ConditionSpec::Anomaly(a.clone()),
            rank: 1,
            label: format!("anomaly {a}"),
            header_value: None,
        });
    }
    let req = run.tx.get(e.tx.clone()).unwrap_or(&[]);
    for (n, v) in &e.view.headers {
        out.push(Feature {
            cond: ConditionSpec::Header(rsh_profile::spec::HeaderCondSpec {
                name: ByteLit(n.to_vec()),
                name_case_sensitive: false,
                present: Some(true),
                value: None,
                occurrence: rsh_profile::spec::OccurrenceSpec::Any,
                count: None,
            }),
            rank: 2,
            label: format!("header {}", String::from_utf8_lossy(n)),
            header_value: Some(v.to_vec()),
        });
        // Value: only when no placeholder expansion falls inside the header line.
        let line_off = crate::util::find(req, n).map(|o| e.tx.start + o);
        let span = line_off.map(|o| o..o + n.len() + v.len() + 4);
        // The Host value usually holds `{{target.host}}` (tainted); a literal Host value (a
        // malformed or foreign host) is a usable feature.
        if !tainted(span) {
            out.push(Feature {
                cond: ConditionSpec::Header(rsh_profile::spec::HeaderCondSpec {
                    name: ByteLit(n.to_vec()),
                    name_case_sensitive: false,
                    present: None,
                    value: Some(BytesMatchSpec {
                        equals: Some(ByteLit(v.to_vec())),
                        ..BytesMatchSpec::default()
                    }),
                    occurrence: rsh_profile::spec::OccurrenceSpec::First,
                    count: None,
                }),
                rank: 3,
                label: format!(
                    "header {}: {}",
                    String::from_utf8_lossy(n),
                    String::from_utf8_lossy(v)
                ),
                header_value: None,
            });
        } else if let Some(re) = line_off.and_then(|o| value_pattern(run, o + n.len(), v)) {
            out.push(Feature {
                cond: ConditionSpec::Header(rsh_profile::spec::HeaderCondSpec {
                    name: ByteLit(n.to_vec()),
                    name_case_sensitive: false,
                    present: None,
                    value: Some(BytesMatchSpec {
                        regex: Some(re.clone()),
                        ..BytesMatchSpec::default()
                    }),
                    occurrence: rsh_profile::spec::OccurrenceSpec::First,
                    count: None,
                }),
                rank: 3,
                label: format!("header {} ~ {re}", String::from_utf8_lossy(n)),
                header_value: None,
            });
        }
    }
    let body_span = e.tx.end.saturating_sub(e.view.body.len())..e.tx.end;
    if !tainted(Some(body_span)) {
        out.push(Feature {
            cond: ConditionSpec::Body(rsh_profile::spec::BodyCondSpec {
                length: None,
                content: Some(BytesMatchSpec {
                    equals: Some(ByteLit(e.view.body.to_vec())),
                    ..BytesMatchSpec::default()
                }),
            }),
            rank: 4,
            label: format!("body of {} bytes", e.view.body.len()),
            header_value: None,
        });
    }
    out.push(Feature {
        cond: ConditionSpec::HeaderCount(rsh_profile::spec::RangeSpec {
            min: Some(e.view.headers.len() as i64),
            max: Some(e.view.headers.len() as i64),
        }),
        rank: 5,
        label: format!("{} header lines", e.view.headers.len()),
        header_value: None,
    });
    out
}
