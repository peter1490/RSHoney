//! Probe → route candidates: request keys, generators, emission.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;

use indexmap::IndexMap;
use rsh_http::ConnPolicy;
use rsh_profile::ByteLit;
use rsh_profile::TemplateSource;
use rsh_profile::spec::{
    BodyFate, BytesMatchSpec, ClassMatchSpec, ConditionSpec, ConnectionSpec, ExactMatchSpec,
    ExactRenderedMatchSpec, FieldCondSpec, FieldFromSpec, MatchSpec, ParametricMatchSpec,
    ReflectSpec, VariableSpec,
};

use crate::analysis::model::{Analysis, FieldClass, IssueKind, ProbeModel, StateSource};
use crate::capture::model::{Dir, ExpansionRecord, OutcomeKind, Party, ProbeRun};
use crate::capture::view::{CaptureMeta, Captures, RunView};
use crate::compiler::emit::{Emitted, FieldExpr, emit};
use crate::compiler::generate::{
    CANONICAL_HOST_FACT, FactNeed, GenInput, Generated, Namer, Place, RunReq, form_values,
    generate, is_form,
};
use crate::compiler::hosts::Hosts;
use crate::compiler::instances::Instances;
use crate::compiler::ir::{MsgIr, instantiate};
use crate::compiler::policy::AT_ONCE_US;
use crate::compiler::repeats::Echoed;
use crate::compiler::request::{ExchangeView, Tail, header_rule, split_exchanges, split_run};
use crate::corpus::TransportKind;
use crate::util::form_fields;

/// Prefix of the reason a probe is skipped (not measured) rather than failed.
pub const NOT_COMPILED: &str = "not compiled: ";

/// Prefix of the reason a probe needs no route: the connection policy alone reproduces it (no
/// request, no answer, the close the reference made or did not make by then).
pub const POLICY_ONLY: &str = "reproduced by the connection policy: ";

/// `validation` of the class route that answers requests the engine delivers as unparseable
/// because a head size limit was broken.
pub const LIMIT_VALIDATION: &str =
    "captured exactly: requests beyond a head size limit, answered alike in every run";

/// `validation` of the class routes that answer a request the engine delivers because a timer on
/// its head or body expired: every such request gets the reference's one answer, whatever it
/// asks for.
pub const TIMEOUT_VALIDATION: &str =
    "captured exactly: requests cut by a timer of the reference, answered alike in every run";

/// The anomaly (kebab case) of a request cut by a timeout.
pub const TIMEOUT_ANOMALY: &str = "incomplete-at-timeout";

/// Head size limit anomalies (kebab case, as in request views).
pub const LIMIT_ANOMALIES: [&str; 5] = [
    "request-line-too-long",
    "header-line-too-long",
    "too-many-headers",
    "head-too-large",
    "too-many-leading-empty-lines",
];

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

/// `validation` of the class rule that keys a non-origin-form request-target holding
/// placeholders.
pub const TARGET_PATTERN_VALIDATION: &str =
    "captured exactly: request-target pattern of the placeholders' alphabets";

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
        /// The path is literal and every parameter name of the query is drawn anew in every
        /// run: the probe asks for a path with a query the reference has no use for.
        blind_query: bool,
    },
    /// A literal path under any query: the reference was seen to answer queries it cannot
    /// know as it answers the bare path (see `any_query`).
    AnyQuery {
        method: Vec<u8>,
        path: String,
    },
    /// The engine delivers the request as unparseable because it broke a head size limit: a
    /// class route on the limit anomaly (and the method, when no placeholder is in it).
    Limit {
        method: Option<Vec<u8>>,
        anomaly: String,
    },
    /// The engine delivers the request because a timer on its head (unparseable) or its body
    /// expired: a class route on that anomaly alone, one per phase. The reference answers such
    /// a request on its timer, so no other route may take it.
    Timeout {
        body: bool,
    },
    /// A request-target that is not origin-form (`rtsp://addr/`, `sip:user@addr`) held
    /// placeholders: a class route on the method and a pattern of the whole target (no route
    /// path pattern can start there).
    TargetPattern {
        method: Vec<u8>,
        regex: String,
    },
}

impl KeyPlan {
    /// Grouping key: routes with the same id compete for the same requests.
    pub fn id(&self) -> String {
        match self {
            KeyPlan::Limit { method, anomaly } => format!(
                "limit {} {anomaly}",
                method
                    .as_deref()
                    .map_or_else(|| "*".to_owned(), hex::encode)
            ),
            KeyPlan::Exact { method, target } => {
                format!("exact {} {}", hex::encode(method), hex::encode(target))
            }
            KeyPlan::Timeout { body } => {
                format!("timeout {}", if *body { "body" } else { "head" })
            }
            KeyPlan::AnyQuery { method, path } => {
                format!("anyquery {} {path}", hex::encode(method))
            }
            KeyPlan::TargetPattern { method, regex } => {
                format!("target {} {regex}", hex::encode(method))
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
                ..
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
            KeyPlan::Exact { .. }
            | KeyPlan::Rendered { .. }
            | KeyPlan::Limit { .. }
            | KeyPlan::Timeout { .. } => "exact",
            KeyPlan::Param { .. } | KeyPlan::AnyQuery { .. } | KeyPlan::TargetPattern { .. } => {
                "parametric"
            }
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
            KeyPlan::Timeout { body } => {
                let unparseable = ConditionSpec::Anomaly("unparseable".into());
                (
                    MatchSpec::Class(ClassMatchSpec {
                        validated: true,
                        validation: Some(TIMEOUT_VALIDATION.into()),
                    }),
                    vec![
                        if *body {
                            ConditionSpec::Not(Box::new(unparseable))
                        } else {
                            unparseable
                        },
                        ConditionSpec::Anomaly(TIMEOUT_ANOMALY.into()),
                    ],
                )
            }
            KeyPlan::Limit { method, anomaly } => {
                let mut conds = vec![
                    ConditionSpec::Anomaly("unparseable".into()),
                    ConditionSpec::Anomaly(anomaly.clone()),
                ];
                if let Some(m) = method {
                    conds.push(ConditionSpec::Method(BytesMatchSpec {
                        equals: Some(ByteLit(m.clone())),
                        ..BytesMatchSpec::default()
                    }));
                }
                (
                    MatchSpec::Class(ClassMatchSpec {
                        validated: true,
                        validation: Some(LIMIT_VALIDATION.into()),
                    }),
                    conds,
                )
            }
            KeyPlan::TargetPattern { method, regex } => (
                MatchSpec::Class(ClassMatchSpec {
                    validated: true,
                    validation: Some(TARGET_PATTERN_VALIDATION.into()),
                }),
                vec![
                    ConditionSpec::Method(BytesMatchSpec {
                        equals: Some(ByteLit(method.clone())),
                        ..BytesMatchSpec::default()
                    }),
                    ConditionSpec::Target(BytesMatchSpec {
                        regex: Some(regex.clone()),
                        ..BytesMatchSpec::default()
                    }),
                ],
            ),
            KeyPlan::AnyQuery { method, path } => (
                MatchSpec::Parametric(ParametricMatchSpec {
                    method: Some(BytesMatchSpec {
                        equals: Some(ByteLit(method.clone())),
                        ..BytesMatchSpec::default()
                    }),
                    path: path.clone(),
                    normalise: Vec::new(),
                    case_insensitive: false,
                    query: None,
                }),
                Vec::new(),
            ),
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
                ..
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
                            fact: Vec::new(),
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
    /// Interim (1xx) responses the reference sent before each exchange's final response,
    /// byte for byte (empty: none). Only `100 Continue` to `Expect: 100-continue` compiles.
    pub interim: Vec<Vec<Vec<u8>>>,
    /// Response times of the reference (µs), without those of [`on_a_timer`] answers.
    pub samples: Vec<u64>,
}

/// Status code of a message's status line (`HTTP/x.y NNN …`), from the exemplar's bytes.
fn status_code(rx: &[u8], m: &MsgIr) -> Option<u16> {
    let seg = m.status.as_ref()?;
    let start = seg.parts.first()?.range.start;
    let end = seg.parts.last()?.range.end;
    let line = rx.get(start..end)?;
    let mut it = line.split(|&b| b == b' ').filter(|t| !t.is_empty());
    let _version = it.next()?;
    let code = it.next()?;
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

/// Whether a request carries `Expect: 100-continue` (name and value ASCII case-insensitive).
pub fn expects_continue(v: &rsh_profile::HttpRequestView) -> bool {
    v.headers.iter().any(|(n, val)| {
        n.eq_ignore_ascii_case(b"expect") && val.trim_ascii().eq_ignore_ascii_case(b"100-continue")
    })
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
    // Connection values (lab/corpus/FORMAT.md): the textual IP address (IPv4 or IPv6) and the
    // port the lab fills in; a route holds for any address or port, as the decoy's own.
    match expr {
        "target.addr" | "client.addr" => return Some("[0-9A-Fa-f:.]{2,45}".to_owned()),
        "target.port" | "client.port" => return Some("[0-9]{1,5}".to_owned()),
        _ => {}
    }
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
        // A value extracted from an earlier response of the connection (format 2
        // `{{var.<name>}}`) is what the reference itself sent: the replica sends the same,
        // so it keys like literal bytes (runs that differ in it fail the exact key).
        if r.is_empty() || x.expr.starts_with("var.") {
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

/// The key of a request the engine delivers as unparseable because of a head size limit: the
/// limit anomaly, which every run must show, and the method when no placeholder is in it.
fn limit_key(
    runs: &[&RunView],
    exchanges: &[Vec<ExchangeView>],
    k: usize,
) -> Result<KeyPlan, String> {
    let anomaly_of = |e: &ExchangeView| {
        LIMIT_ANOMALIES
            .iter()
            .find(|a| e.view.anomalies.iter().any(|x| x == *a))
            .map(|a| (*a).to_owned())
    };
    let mut anomaly: Option<String> = None;
    let mut method: Option<Vec<u8>> = None;
    let mut plain = true;
    for (r, ex) in runs.iter().zip(exchanges) {
        let Some(e) = ex.get(k) else {
            return Err(format!("run {} has fewer requests", r.run.run));
        };
        if !e.is_limit() {
            return Err(format!(
                "request {k} breaks a head size limit in some runs only (run {})",
                r.run.run
            ));
        }
        let a = anomaly_of(e)
            .ok_or_else(|| format!("request {k}: limit without a known limit anomaly"))?;
        if anomaly.as_ref().is_some_and(|x| *x != a) {
            return Err(format!(
                "request {k} breaks different limits in different runs"
            ));
        }
        anomaly = Some(a);
        let tainted = r.run.expansions.iter().any(|x| {
            let xr = exp_range(x);
            !xr.is_empty() && overlaps(&xr, &e.method_span)
        });
        plain &= !tainted;
        match &method {
            Some(m) if m.as_slice() != e.view.method.as_ref() => plain = false,
            _ => method = Some(e.view.method.to_vec()),
        }
    }
    Ok(KeyPlan::Limit {
        method: method.filter(|m| plain && !m.is_empty()),
        anomaly: anomaly.ok_or_else(|| format!("request {k}: no run"))?,
    })
}

/// The key of a request cut by a timer of the reference, which every run must show.
fn timeout_key(
    runs: &[&RunView],
    exchanges: &[Vec<ExchangeView>],
    k: usize,
    body: bool,
) -> Result<KeyPlan, String> {
    for (r, ex) in runs.iter().zip(exchanges) {
        let cut = ex
            .get(k)
            .is_some_and(|e| e.view.anomalies.iter().any(|a| a == TIMEOUT_ANOMALY));
        if !cut {
            return Err(format!(
                "request {k} is cut by a timer in some runs only (run {})",
                r.run.run
            ));
        }
    }
    Ok(KeyPlan::Timeout { body })
}

/// The key of a non-origin-form target holding placeholders: the whole target as a pattern
/// (literal bytes, and each placeholder's alphabet), checked against every run.
fn target_pattern_key(
    runs: &[&RunView],
    exchanges: &[Vec<ExchangeView>],
    k: usize,
    method: Vec<u8>,
    target0: &[u8],
    exps0: &[(Range<usize>, &ExpansionRecord)],
) -> Result<KeyPlan, String> {
    let mut regex = String::from("(?-u)^");
    let mut pos = 0usize;
    for (r, x) in exps0 {
        let re = placeholder_regex(&x.expr).ok_or_else(|| {
            format!(
                "placeholder {} in the request-target has no route pattern",
                x.expr
            )
        })?;
        regex.push_str(&regex_bytes(target0.get(pos..r.start).unwrap_or(&[])));
        regex.push_str(&format!("(?:{re})"));
        pos = r.end;
    }
    regex.push_str(&regex_bytes(target0.get(pos..).unwrap_or(&[])));
    regex.push('$');
    let re = regex::bytes::Regex::new(&regex).map_err(|e| format!("target pattern: {e}"))?;
    for (r, ex) in runs.iter().zip(exchanges) {
        let Some(e) = ex.get(k) else {
            return Err(format!("run {} has fewer requests", r.run.run));
        };
        if e.view.method.as_ref() != method.as_slice() {
            return Err(format!("request {k} method differs in run {}", r.run.run));
        }
        if !re.is_match(&e.view.target) {
            return Err(format!(
                "request {k}: the target of run {} does not match the placeholders' pattern",
                r.run.run
            ));
        }
    }
    Ok(KeyPlan::TargetPattern { method, regex })
}

fn build_key(
    runs: &[&RunView],
    exchanges: &[Vec<ExchangeView>],
    k: usize,
) -> Result<KeyPlan, String> {
    let (Some(r0), Some(e0)) = (runs.first(), exchanges.first().and_then(|v| v.get(k))) else {
        return Err("no exemplar request".into());
    };
    if e0.is_limit() {
        return limit_key(runs, exchanges, k);
    }
    if e0.view.anomalies.iter().any(|a| a == TIMEOUT_ANOMALY) {
        return timeout_key(runs, exchanges, k, e0.parsed);
    }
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
    if !target0.starts_with(b"/") {
        return target_pattern_key(runs, exchanges, k, method, &target0, &exps0);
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
    let mut params: Vec<ParamPlan> = Vec::new();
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
    // Per path parameter: the first and last expansion it covers (placeholders of one path
    // segment, with the literal bytes between them, form one parameter).
    let mut members: Vec<(usize, usize)> = Vec::new();
    for (i, (r, x)) in exps0.iter().enumerate() {
        let re = placeholder_regex(&x.expr).ok_or_else(|| {
            format!(
                "placeholder {} in the request-target has no route pattern",
                x.expr
            )
        })?;
        let lit = lits.get(i).cloned().unwrap_or(0..0);
        let lit_bytes = target0.get(lit.clone()).unwrap_or(&[]);
        let in_path = inside(r, &path_r);
        if in_path
            && seg_has_param
            && inside(&lit, &path_r)
            && !lit_bytes.contains(&b'/')
            && lit_bytes
                .iter()
                .all(|&c| c.is_ascii() && !c.is_ascii_control() && c != b'{' && c != b'}')
        {
            // Same path segment as the previous placeholder: one parameter covers both.
            if let (Some(p), Some(m)) = (params.last_mut(), members.last_mut()) {
                let mut re_all = p.regex.strip_suffix('$').unwrap_or(&p.regex).to_owned();
                re_all.push_str(&regex_bytes(lit_bytes));
                re_all.push_str(&re);
                re_all.push('$');
                p.regex = re_all;
                m.1 = i;
            }
            continue;
        }
        push_lit(&mut path, &mut query, &mut seg_has_param, &lit)?;
        if in_path {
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
            members.push((i, i));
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
    if !path.starts_with('/') {
        return Err(format!(
            "placeholder in a request-target that is not origin-form ({}): a route path pattern starts with `/`",
            String::from_utf8_lossy(target0.get(..target0.len().min(40)).unwrap_or(&[]))
        ));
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
        for (i, (xr, _)) in xs.iter().enumerate() {
            rebuilt.extend_from_slice(
                lits.get(i)
                    .and_then(|l| target0.get(l.clone()))
                    .unwrap_or(&[]),
            );
            rebuilt.extend_from_slice(e.view.target.get(xr.clone()).unwrap_or(&[]));
        }
        // A parameter's value: from its first placeholder to the end of its last.
        for (p, &(first, last)) in params.iter_mut().zip(&members) {
            let (Some((a, _)), Some((b, _))) = (xs.get(first), xs.get(last)) else {
                continue;
            };
            p.values.push(
                e.view
                    .target
                    .get(a.start..b.end.max(a.start))
                    .unwrap_or(&[])
                    .to_vec(),
            );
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
    let blind_query = params.is_empty()
        && query_r
            .as_ref()
            .is_some_and(|q| random_names(&target0, q, &exps0));
    Ok(KeyPlan::Param {
        method,
        path,
        query: query_r.map(|_| format!("(?-u)^{query}$")),
        params,
        blind_query,
    })
}

/// Longest query that counts as one the reference has no use for: a longer one may be answered
/// for its length.
const MAX_BLIND_QUERY: usize = 128;

/// Whether every `&`-separated parameter of the query at `q` starts with a placeholder.
fn random_names<T>(target: &[u8], q: &Range<usize>, placeholders: &[(Range<usize>, T)]) -> bool {
    let Some(query) = target.get(q.clone()) else {
        return false;
    };
    if query.is_empty() || query.len() > MAX_BLIND_QUERY {
        return false;
    }
    let mut start = q.start;
    query.split(|&c| c == b'&').all(|parameter| {
        let random = placeholders.iter().any(|(r, _)| r.start == start);
        start = start.saturating_add(parameter.len()).saturating_add(1);
        random
    })
}

/// Prepares one probe. Errors name the probe (and field).
/// Microseconds from the last received chunk to the server's FIN, when the server closed the
/// connection after the client's last write.
pub(crate) fn idle_gap_us(run: &ProbeRun) -> Option<u64> {
    if run.outcome.kind != OutcomeKind::Fin
        || run.outcome.by != Party::Server
        || client_ended_first(run).is_some()
    {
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

/// The client ended its sending side (a `shutdown` or `close` step) before the connection's
/// outcome: a server close after it may answer the client's end of stream.
pub(crate) fn client_ended_first(run: &ProbeRun) -> Option<u64> {
    run.steps
        .iter()
        .filter(|s| (s.kind == "shutdown" || s.kind == "close") && s.t_start_us <= run.outcome.t_us)
        .map(|s| s.t_start_us)
        .min()
}

/// The response head announces that the server closes after it: `Connection: close`, or an
/// HTTP/1.0 status line without `Connection: keep-alive` (RFC 9112 §9.3).
fn announces_close(rx: &[u8], m: &MsgIr) -> bool {
    let msg = rx.get(m.range.clone()).unwrap_or(&[]);
    let head_end = crate::util::find(msg, b"\r\n\r\n").unwrap_or(msg.len());
    let head = msg.get(..head_end).unwrap_or(&[]);
    let mut lines = head.split(|&b| b == b'\n');
    let http10 = lines.next().is_some_and(|l| l.starts_with(b"HTTP/1.0"));
    let mut close = false;
    let mut keep = false;
    for l in lines {
        let Some(c) = l.iter().position(|&b| b == b':') else {
            continue;
        };
        let (name, value) = (l.get(..c).unwrap_or(&[]), l.get(c + 1..).unwrap_or(&[]));
        if !name.trim_ascii().eq_ignore_ascii_case(b"connection") {
            continue;
        }
        for t in value.split(|&b| b == b',') {
            let t = t.trim_ascii();
            close |= t.eq_ignore_ascii_case(b"close");
            keep |= t.eq_ignore_ascii_case(b"keep-alive");
        }
    }
    close || (http10 && !keep)
}

/// Every byte the client sent forms complete requests, bodies included (a declared
/// `Content-Length` is fully sent).
pub(crate) fn requests_complete(r: &RunView, ex: &[ExchangeView]) -> bool {
    ex.last().is_some_and(|e| e.tx.end == r.tx.len())
        && ex.iter().all(|e| {
            e.parsed
                && e.body_complete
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
/// `policy`: the connection policy the requests are delimited with (the derived one).
pub fn prepare<'a>(
    src: usize,
    an: &'a Analysis,
    caps: &'a Captures,
    model: &'a ProbeModel,
    idle_close_us: u64,
    policy: &ConnPolicy,
) -> Result<ProbeIr<'a>, Vec<ProbeError>> {
    let set = an.corpus.set.clone();
    let err = |field: Option<String>, message: String| ProbeError {
        set: set.clone(),
        probe: model.probe.clone(),
        field,
        message,
    };
    if model.transport == TransportKind::Udp {
        return Err(vec![err(
            None,
            format!(
                "{NOT_COMPILED}transport {} (HTTP over TCP or TLS only)",
                model.transport
            ),
        )]);
    }
    // Over TLS from the first byte, or after a STARTTLS step: the captured bytes are the
    // HTTP inside. Plain bytes sent to a TLS port (the corpus speaks TLS to that service, or
    // the target names an SNI for it) never reach HTTP: the TLS layer answers them.
    let over_tls = model.transport == TransportKind::Tls
        || caps
            .runs_of(&model.probe)
            .iter()
            .any(|r| !r.run.tls.is_empty());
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
    if tls_service && !over_tls {
        return Err(vec![err(
            None,
            format!(
                "{NOT_COMPILED}plain bytes to TLS service {} (the TLS layer answers them)",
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
    let splits: Vec<(Vec<ExchangeView>, Option<Tail>)> = runs
        .iter()
        // An incomplete head the client half-closed after: with `eof.incomplete_head: delegate`
        // the engine hands it to the handler as an exchange of its own.
        .map(|r| split_run(&r.tx, &r.run, policy))
        .collect();
    let tails: Vec<Option<Tail>> = splits.iter().map(|s| s.1.clone()).collect();
    let exchanges: Vec<Vec<ExchangeView>> = splits.into_iter().map(|s| s.0).collect();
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
    // Interim responses: a 1xx message other than 101 (which ends the exchange: upgrade)
    // belongs to the exchange of the next final message. Only constant `100 Continue` bytes
    // answering `Expect: 100-continue` have a runtime form (the engine's interim policy).
    let mut interim: Vec<Vec<Vec<u8>>> = vec![Vec::new(); n_ex];
    {
        let mut finals = Vec::with_capacity(msgs.len());
        let mut k = 0usize;
        for m in std::mem::take(&mut msgs) {
            let code = status_code(&r0.rx, &m);
            if !matches!(code, Some(c) if (100..200).contains(&c) && c != 101) {
                finals.push(m);
                k += 1;
                continue;
            }
            let c = code.unwrap_or(0);
            let constant = m.parts().iter().all(|p| p.field.is_none());
            let expect = exchanges
                .iter()
                .all(|ex| ex.get(k).is_some_and(|e| expects_continue(&e.view)));
            let bytes = r0.rx.get(m.range.clone()).unwrap_or(&[]).to_vec();
            if c != 100 {
                errs.push(err(
                    None,
                    format!(
                        "request {k}: interim {c} response (only 100 Continue has a runtime form: connection_policy.interim)"
                    ),
                ));
            } else if !expect {
                errs.push(err(
                    None,
                    format!(
                        "request {k}: 100 Continue to a request without Expect: 100-continue (no runtime form)"
                    ),
                ));
            } else if !constant {
                errs.push(err(
                    None,
                    format!("request {k}: the 100 Continue response varies between runs (no runtime form)"),
                ));
            } else if let Some(slot) = interim.get_mut(k) {
                slot.push(bytes);
            } else {
                errs.push(err(
                    None,
                    format!("interim response after the last request ({k}) (no runtime form)"),
                ));
            }
        }
        msgs = finals;
    }
    if msgs.len() > n_ex {
        errs.push(err(
            None,
            format!(
                "{} response messages for {n_ex} requests (unsolicited data has no runtime form)",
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
            // The engine has a header timer to delegate from (such a request is unparseable);
            // nothing answers when a timer on the body fires.
            if e.parsed
                && !e
                    .view
                    .anomalies
                    .iter()
                    .any(|a| a == "incomplete-at-timeout")
                && on_a_timer(r, m.step, policy)
            {
                errs.push(err(
                    None,
                    format!(
                        "request {k}: the reference answers the unfinished request only when a timer of its own expires (no runtime form)"
                    ),
                ));
                break;
            }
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
    // A request whose body never completes, in every run, and no answer: the engine waits for
    // the body and never hands the request over; the body timeout or the client ends it.
    if msgs.is_empty()
        && n_ex == 1
        && tails.iter().all(Option::is_none)
        && exchanges
            .iter()
            .all(|ex| ex.first().is_some_and(|e| e.parsed && !e.body_complete))
    {
        match body_wait(&runs, &exchanges, policy) {
            Ok(why) => return Err(vec![err(None, format!("{POLICY_ONLY}{why}"))]),
            Err(why) => errs.push(err(
                None,
                format!("the request body never completes, and {why}"),
            )),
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
    // Every run's client half-closed (or closed) after sending complete requests and before
    // the server's FIN: the engine closes at that end of stream once it has answered, so the
    // route keeps the connection unless its answer announces the close itself.
    let eof_close = server_closed
        && model.outcome.kind == OutcomeKind::Fin
        && runs
            .iter()
            .zip(&exchanges)
            .all(|(r, ex)| requests_complete(r, ex) && client_ended_first(&r.run).is_some())
        && !reachable
            .checked_sub(1)
            .and_then(|k| msgs.get(k))
            .is_some_and(|m| announces_close(&r0.rx, m));
    // The reference closed long after its answer while client bytes were unread, in every
    // run, and the connection policy lingers only briefly (FIN first): the route holds the
    // connection until the observed close.
    let hang_ms = (policy.linger.shutdown_first
        && server_closed
        && model.outcome.kind == OutcomeKind::Fin
        && !idle_close
        && !eof_close
        && runs.iter().zip(&exchanges).zip(&tails).all(|((r, ex), t)| {
            (t.is_some() || !requests_complete(r, ex))
                && idle_gap_us(&r.run).is_some_and(|g| g > idle_close_us)
        }))
    .then(|| runs.iter().filter_map(|r| idle_gap_us(&r.run)).min())
    .flatten()
    .map(|us| us / 1000);
    let mut fates = vec![ConnectionSpec::KeepAlive; n_ex];
    if server_closed && !idle_close && !eof_close && reachable > 0 {
        let fate = if model.outcome.kind == OutcomeKind::Rst {
            ConnectionSpec::Reset
        } else if let Some(max_ms) = hang_ms {
            ConnectionSpec::Hang(rsh_profile::spec::HangSpec { max_ms })
        } else {
            ConnectionSpec::Close
        };
        if let Some(f) = fates.get_mut(reachable - 1) {
            *f = fate;
        }
    }
    if n_ex == 0 {
        if msgs.is_empty() {
            match policy_only(&runs, &tails, policy) {
                Ok(why) => return Err(vec![err(None, format!("{POLICY_ONLY}{why}"))]),
                Err(why) => {
                    return Err(vec![err(
                        None,
                        format!("the probe sends no complete request, and {why}"),
                    )]);
                }
            }
        }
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
        // A body that never completes cannot be drained: the answer leaves it unread, and
        // the connection policy's lingering close reads what follows.
        if exchanges
            .iter()
            .any(|ex| ex.get(k).is_some_and(|e| !e.body_complete))
        {
            *slot = Some(BodyFate::Ignore);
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
    let samples = model
        .responses
        .iter()
        .flat_map(|rm| {
            runs.iter()
                .filter(|r| !on_a_timer(r, rm.step, policy))
                .filter_map(|r| r.run.step(rm.step).and_then(|s| s.response_us))
        })
        .collect();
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
        interim,
        samples,
    })
}

/// Whether the answer of step `step` was sent by one of the server's own timers: its first byte
/// followed the client's last one by a second or more while the request was unfinished. Such a
/// time says how long the server waits for a client, not how long it takes to answer one:
/// pooled into a latency class it would hold up ordinary requests for as long.
fn on_a_timer(r: &RunView, step: usize, policy: &ConnPolicy) -> bool {
    let Some(s) = r.run.step(step) else {
        return false;
    };
    let (Some([start, _]), Some(AT_ONCE_US..)) = (s.rx, s.response_us) else {
        return false;
    };
    let events = &r.run.events;
    let Some(first) = events
        .iter()
        .find(|e| e.dir == Dir::Rx && e.off.saturating_add(e.len) > start)
    else {
        return false;
    };
    // What the client had sent when the answer began.
    let sent = events
        .iter()
        .filter(|e| e.dir == Dir::Tx && e.t_us <= first.t_us)
        .map(|e| e.off.saturating_add(e.len))
        .max()
        .and_then(|n| usize::try_from(n).ok());
    let Some(bytes) = sent.and_then(|n| r.tx.get(..n)) else {
        return false;
    };
    let (requests, tail) = split_exchanges(bytes, &[], policy);
    tail.is_some_and(|t| t.incomplete) || requests.last().is_some_and(|e| !e.body_complete)
}

/// Whether `policy` alone reproduces a probe that sends no complete request and gets no
/// answer: in every run the reference closed when the policy's timeout for that state fires
/// (no earlier, and before the next whole second after it), or the client ended the connection
/// before that timeout. `Ok`: why; `Err`: what does not fit.
fn policy_only(
    runs: &[&RunView],
    tails: &[Option<Tail>],
    policy: &ConnPolicy,
) -> Result<String, String> {
    let mut why: Vec<String> = Vec::new();
    for (r, tail) in runs.iter().zip(tails) {
        let run = &r.run;
        if !r.rx.is_empty() {
            return Err(format!("run {} received bytes", run.run));
        }
        let connect = run.timing.connect_us.unwrap_or(0);
        let first_tx = run
            .events
            .iter()
            .filter(|e| e.dir == Dir::Tx)
            .map(|e| e.t_us)
            .min();
        // The client half-closed and the server closed soon after, without an answer: the
        // engine closes at that end of stream (before a request, or an incomplete head with
        // `eof.incomplete_head: close`).
        let shutdown = run
            .steps
            .iter()
            .find(|s| s.kind == "shutdown")
            .map(|s| s.t_start_us);
        if let Some(sd) = shutdown
            && run.outcome.by == Party::Server
            && run.outcome.kind == OutcomeKind::Fin
            && run.outcome.t_us >= sd
            && run.outcome.t_us - sd <= 1_000_000
        {
            match (first_tx, tail) {
                (None, _) => {
                    why.push("client half close before a request: the engine closes".into());
                    continue;
                }
                (Some(_), Some(t))
                    if t.incomplete && policy.eof.incomplete_head == rsh_http::OnEof::Close =>
                {
                    why.push(
                        "client half close of an incomplete head: the engine closes (eof.incomplete_head close)"
                            .into(),
                    );
                    continue;
                }
                _ => {}
            }
        }
        let (rule, start, state) = match (first_tx, tail) {
            (None, _) => (
                policy.timeouts.initial_idle.clone(),
                connect,
                "initial idle",
            ),
            (Some(t), Some(tail)) if tail.incomplete => {
                let start = match policy.timeouts.header_start {
                    rsh_http::HeaderTimerStart::FirstByte => t,
                    _ => connect,
                };
                let sent = r.tx.get(tail.tx.clone()).unwrap_or(&[]);
                (header_rule(policy, sent), start, "header")
            }
            _ => {
                return Err(format!(
                    "run {}: bytes that are not a request head",
                    run.run
                ));
            }
        };
        let closes = rule.filter(|x| matches!(x.on_fire, rsh_http::OnTimeout::Close));
        let elapsed_ms = run.outcome.t_us.saturating_sub(start) / 1000;
        let by_server = run.outcome.by == Party::Server;
        match (by_server, run.outcome.kind, closes) {
            (true, OutcomeKind::Fin, Some(x)) => {
                if elapsed_ms < x.after_ms || elapsed_ms > x.after_ms.saturating_add(1000) {
                    return Err(format!(
                        "run {}: closed after {elapsed_ms} ms, the {state} timeout is {} ms",
                        run.run, x.after_ms
                    ));
                }
                why.push(format!("{state} timeout {} ms", x.after_ms));
            }
            (true, kind, _) => {
                return Err(format!(
                    "run {}: the reference ended the connection ({kind:?}) with no {state} timeout that closes then",
                    run.run
                ));
            }
            (false, _, Some(x)) if elapsed_ms >= x.after_ms => {
                return Err(format!(
                    "run {}: the client ended the connection after {elapsed_ms} ms, past the {state} timeout ({} ms)",
                    run.run, x.after_ms
                ));
            }
            (false, kind, _) => why.push(format!(
                "client {} before the {state} timeout",
                match kind {
                    OutcomeKind::Rst => "reset",
                    OutcomeKind::Fin => "close",
                    _ => "end",
                }
            )),
        }
    }
    why.sort();
    why.dedup();
    if why.is_empty() {
        return Err("no reference run".into());
    }
    Ok(format!("no request, no answer; {}", why.join("; ")))
}

/// Whether the connection policy alone reproduces a request whose body never completes and
/// gets no answer: in every run the reference closed when the body timeout fires (from the
/// end of the head, before the next whole second after it), or the client ended the
/// connection before that timeout. `Ok`: why; `Err`: what does not fit.
fn body_wait(
    runs: &[&RunView],
    exchanges: &[Vec<ExchangeView>],
    policy: &ConnPolicy,
) -> Result<String, String> {
    let rule = policy.timeouts.body.as_ref();
    let mut why: Vec<String> = Vec::new();
    for (r, ex) in runs.iter().zip(exchanges) {
        let run = &r.run;
        if !r.rx.is_empty() {
            return Err(format!("run {} received bytes", run.run));
        }
        let Some(e) = ex.first() else {
            return Err(format!("run {} has no request", run.run));
        };
        let req = r.tx.get(e.tx.clone()).unwrap_or(&[]);
        let head_len = crate::util::find(req, b"\r\n\r\n")
            .map(|p| p + 4)
            .or_else(|| crate::util::find(req, b"\n\n").map(|p| p + 2))
            .ok_or_else(|| format!("run {}: no end of head", run.run))?;
        let head_end = e.tx.start.saturating_add(head_len).saturating_sub(1);
        let head_sent = run
            .steps
            .iter()
            .find_map(|s| {
                let [a, b] = s.tx?;
                let (a, b) = (
                    usize::try_from(a).unwrap_or(usize::MAX),
                    usize::try_from(b).unwrap_or(usize::MAX),
                );
                (a <= head_end && head_end < b).then_some(s.t_end_us)
            })
            .ok_or_else(|| format!("run {}: the end of the head was not sent", run.run))?;
        let elapsed_ms = run.outcome.t_us.saturating_sub(head_sent) / 1000;
        let closes = rule.filter(|x| matches!(x.on_fire, rsh_http::OnTimeout::Close));
        match (run.outcome.by == Party::Server, run.outcome.kind, closes) {
            (true, OutcomeKind::Fin, Some(x)) => {
                if elapsed_ms < x.after_ms || elapsed_ms > x.after_ms.saturating_add(1000) {
                    return Err(format!(
                        "run {}: closed {elapsed_ms} ms after the head, the body timeout is {} ms",
                        run.run, x.after_ms
                    ));
                }
                why.push(format!("body timeout {} ms", x.after_ms));
            }
            (true, kind, _) => {
                return Err(format!(
                    "run {}: the reference ended the connection ({kind:?}) with no body timeout that closes then",
                    run.run
                ));
            }
            (false, _, Some(x)) if elapsed_ms >= x.after_ms => {
                return Err(format!(
                    "run {}: the client ended the connection {elapsed_ms} ms after the head, past the body timeout ({} ms)",
                    run.run, x.after_ms
                ));
            }
            (false, _, _) => why.push("the client gave up before the body timeout".into()),
        }
    }
    why.sort();
    why.dedup();
    if why.is_empty() {
        return Err("no reference run".into());
    }
    Ok(format!(
        "the body never completes, no answer: the engine waits for it; {}",
        why.join("; ")
    ))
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
    // A body that never completed was answered on the head, whenever the client sent it.
    if e.body_complete && step_of(last).is_none_or(|s| s < answer_step) {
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
    /// The message the response was emitted from: the captured one, with the places its values
    /// were found in made fields. A class rule is built from it.
    pub message: Option<MsgIr>,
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
#[allow(clippy::too_many_arguments)]
pub(crate) async fn cands_of(
    pi: usize,
    p: &ProbeIr<'_>,
    an: &Analysis,
    echo_src: &HashSet<String>,
    echoed: &[Echoed],
    instances: &Instances,
    hosts: &Hosts,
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
                KeyPlan::Exact { .. }
                | KeyPlan::Rendered { .. }
                | KeyPlan::AnyQuery { .. }
                | KeyPlan::Limit { .. }
                | KeyPlan::Timeout { .. }
                | KeyPlan::TargetPattern { .. } => Vec::new(),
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
        // Fields that hold one value of the server (`Field::same_as`) read one variable.
        let mut shared: HashMap<String, FieldExpr> = HashMap::new();
        let mut vars = IndexMap::new();
        let mut profile_vars = Vec::new();
        let mut facts = key.facts();
        let mut ok = true;
        // Fields that are a piece of a value the client sent: what surrounds them is part of
        // the echo.
        let mut widened: Vec<(String, Vec<u8>, Vec<u8>)> = Vec::new();
        if let Some(m) = msg {
            for part in m.parts() {
                let Some(id) = &part.field else { continue };
                let Some(f) = an.field(id) else {
                    errs.push(err(Some(id.clone()), "unknown field".into()));
                    ok = false;
                    continue;
                };
                let group = f.same_as.as_ref().unwrap_or(id);
                if let Some(e) = shared.get(group) {
                    if let Some(expr) = &e.expr {
                        g.exprs.insert((p.src, id.clone()), expr.clone());
                    }
                    exprs.insert(id.clone(), e.clone());
                    continue;
                }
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
                        let e = FieldExpr {
                            expr: Some(expr),
                            class: note,
                        };
                        shared.insert(group.clone(), e.clone());
                        exprs.insert(id.clone(), e);
                    }
                    Ok(Generated::Within {
                        part,
                        before,
                        after,
                        note,
                    }) => {
                        g.exprs.insert((p.src, id.clone()), part.clone());
                        widened.push((id.clone(), before, after));
                        let e = FieldExpr {
                            expr: Some(part),
                            class: note,
                        };
                        shared.insert(group.clone(), e.clone());
                        exprs.insert(id.clone(), e);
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
        let widened_msg = match msg.filter(|_| !widened.is_empty()) {
            Some(m) => match crate::compiler::ir::widen(m, &r0.rx, &widened) {
                Ok(w) => Some(w),
                Err(e) => {
                    errs.push(err(None, e));
                    continue;
                }
            },
            None => None,
        };
        let msg = widened_msg.as_ref().or(msg);
        // Places another probe shows to be a form field written back.
        let echoed_msg = match msg {
            Some(m) => {
                let body = match (m.body.first(), m.body.last()) {
                    (Some(a), Some(b)) => a.range.start..b.range.end,
                    _ => 0..0,
                };
                let mut places = Vec::new();
                for e in echoed.iter().filter(|e| e.probe == pi && e.exchange == k) {
                    for (i, at) in e.at.iter().enumerate() {
                        let id = format!("echo:{}#{}.{k}", e.name, i);
                        let escaped = if body.contains(&at.start) {
                            " | html"
                        } else {
                            ""
                        };
                        exprs.insert(
                            id.clone(),
                            FieldExpr {
                                expr: Some(format!("req.form.{}{escaped}", e.name)),
                                class: format!(
                                    "the form field {} written back, as {} shows it",
                                    e.name, e.shown_by
                                ),
                            },
                        );
                        places.push((at.clone(), id));
                    }
                }
                for (i, v) in instances.of(pi, k).enumerate() {
                    let id = format!("instance:{}#{i}.{k}", v.var);
                    exprs.insert(
                        id.clone(),
                        FieldExpr {
                            expr: Some(v.var.clone()),
                            class: "a value fixed once per server instance".into(),
                        },
                    );
                    if let Some(spec) = instances.vars.get(&v.var)
                        && !profile_vars.iter().any(|(n, _)| *n == v.var)
                    {
                        profile_vars.push((v.var.clone(), spec.clone()));
                    }
                    places.push((v.at.clone(), id));
                }
                if places.is_empty() {
                    None
                } else {
                    match crate::compiler::ir::split_fields(m, &places) {
                        Ok(w) => Some(w),
                        Err(e) => {
                            errs.push(err(None, e));
                            continue;
                        }
                    }
                }
            }
            None => None,
        };
        let mut msg = echoed_msg.as_ref().or(msg).cloned();
        // An answer may name the host it was asked for.
        let mut echoes = 0usize;
        for (i, place) in hosts.of(pi, k).enumerate() {
            let id = format!("host:named#{i}.{k}");
            let Some(covered) = msg
                .as_ref()
                .and_then(|m| crate::compiler::ir::cover(m, &r0.rx, &place.at, &id))
            else {
                errs.push(err(
                    Some(id),
                    "a Host that the answer names is not inside one line of it".to_owned(),
                ));
                continue;
            };
            msg = Some(covered);
            let escaped = if place.in_body { " | html" } else { "" };
            let fallback = server_name_fact(&p.meta.target.facts);
            let spec = echo_var(&place.shape, fallback.as_ref().map(|f| f.0.as_str()));
            facts.extend(fallback.map(|f| f.1));
            let var = match vars.iter().find(|(_, v)| **v == spec) {
                Some((name, _)) => name.clone(),
                None => {
                    echoes = echoes.saturating_add(1);
                    let name = format!("h{echoes}");
                    vars.insert(name.clone(), spec);
                    name
                }
            };
            exprs.insert(
                id,
                FieldExpr {
                    expr: Some(format!("{var}{escaped}")),
                    class: "the Host the client sent, named back by the answer".into(),
                },
            );
        }
        match emit(msg.as_ref(), &r0.rx, &exprs, inline_max, fate) {
            Ok(emitted) => out.push(Cand {
                message: msg.clone(),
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
    for c in &mut out {
        prune_vars(c);
    }
    if errs.is_empty() { Ok(out) } else { Err(errs) }
}

/// The persona fact that holds the server's own name, as the read path and the fact needed.
fn server_name_fact(
    facts: &std::collections::BTreeMap<String, Vec<String>>,
) -> Option<(String, FactNeed)> {
    let note = "the server's own name, written where the Host of a request is not echoed";
    for key in ["server_names", "server_name"] {
        let Some(values) = facts.get(key) else {
            continue;
        };
        let (read, value) = match values.as_slice() {
            [] => continue,
            [one] => (key.to_owned(), serde_json::Value::from(one.clone())),
            many => (format!("{key}.0"), serde_json::Value::from(many.to_vec())),
        };
        return Some((
            read,
            FactNeed {
                path: key.to_owned(),
                value,
                note: note.into(),
            },
        ));
    }
    None
}

/// The variable that writes a request's `Host` back as `shape` says. Without a fact for the
/// server's name there is nothing else to write, and every `Host` is echoed.
fn echo_var(shape: &crate::compiler::hosts::Shape, fallback: Option<&str>) -> VariableSpec {
    VariableSpec {
        reflect: Some(ReflectSpec {
            part: if shape.name_only {
                "req.host_name"
            } else {
                "req.host"
            }
            .into(),
            encode: if shape.lower {
                vec!["lower".into()]
            } else {
                Vec::new()
            },
            max_len: None,
            default: ByteLit::default(),
            only: fallback.map(|_| shape.only.clone()),
            otherwise: fallback.map(|f| TemplateSource::Text(format!("${{fact.{f}}}"))),
        }),
        ..VariableSpec::default()
    }
}

/// Whether `text` reads the variable `name` as `${name}` or `${name | filter}`.
fn reads_var(text: &str, name: &str) -> bool {
    [
        format!("${{{name}}}"),
        format!("${{{name} |"),
        format!("${{{name}|"),
    ]
    .iter()
    .any(|r| text.contains(r.as_str()))
}

/// Drops the route variables that neither the response, a `set` action nor another kept
/// variable reads. A value generated for a field that a later place replaced (a named `Host`,
/// a value written back) would otherwise stay, and make two answers that render the same look
/// different to the class rules.
fn prune_vars(c: &mut Cand) {
    let Ok(mut text) = serde_yaml_ng::to_string(&c.emitted.response) else {
        return;
    };
    for (_, _, value) in &c.sets {
        text.push_str(value);
        text.push('\n');
    }
    let mut keep: HashSet<String> = HashSet::new();
    loop {
        let found: Vec<(String, String)> = c
            .vars
            .iter()
            .filter(|(n, _)| !keep.contains(*n) && reads_var(&text, n))
            .map(|(n, v)| (n.clone(), serde_yaml_ng::to_string(v).unwrap_or_default()))
            .collect();
        if found.is_empty() {
            break;
        }
        for (n, spec) in found {
            keep.insert(n);
            text.push_str(&spec);
        }
    }
    c.vars.retain(|n, _| keep.contains(n));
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
    /// Tells captured requests apart where nothing else does, but no server answers by it: the
    /// bytes of a body or of a form value, which the next client writes otherwise.
    pub last_resort: bool,
}

/// Which persona facts the values of a form field were found among, across every probe: by
/// field name and by whether the value holds `@` (an address and a name are answered apart).
pub(crate) type FieldFacts = BTreeMap<(Vec<u8>, bool), BTreeSet<String>>;

/// Shortest form value looked up among the persona facts: a shorter one is there by chance.
const MIN_ACCOUNT_LEN: usize = 3;

/// Longest form value a condition may hold as written.
const MAX_WRITTEN_VALUE: usize = 64;

/// The persona facts each form field was seen to take a value of.
pub(crate) fn field_facts(probes: &[ProbeIr<'_>]) -> FieldFacts {
    let mut found = FieldFacts::new();
    for p in probes {
        for e in p.exchanges.iter().flatten() {
            for (name, value) in form_values(&e.view) {
                if value.len() < MIN_ACCOUNT_LEN {
                    continue;
                }
                for (key, values) in &p.meta.target.facts {
                    if values.iter().any(|v| v.as_bytes() == value.as_slice()) {
                        found
                            .entry((name.clone(), value.contains(&b'@')))
                            .or_default()
                            .insert(key.clone());
                    }
                }
            }
        }
    }
    found
}

/// The name of the method an XML-RPC call names, and where in `body`.
fn method_name(body: &[u8]) -> Option<(&[u8], Range<usize>)> {
    let open = b"<methodName>";
    let from = crate::util::find(body, open)?.checked_add(open.len())?;
    let length = crate::util::find(body.get(from..)?, b"</methodName>")?;
    let range = from..from.checked_add(length)?;
    let name = body.get(range.clone())?;
    let plain = !name.is_empty()
        && name.len() <= MAX_WRITTEN_VALUE
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    plain.then_some((name, range))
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
    if literal == 0 {
        // The whole value is the connection's address (`{{target.addr}}`): an IP literal, told
        // apart from a host name by its form whatever the decoy's address.
        let addr = run
            .run
            .expansions
            .iter()
            .find(|x| exp_range(x) == (start..end))
            .is_some_and(|x| matches!(x.expr.as_str(), "target.addr" | "client.addr"));
        return addr.then(|| format!("(?-u)^(?:{IP_LITERAL})$"));
    }
    Some(re)
}

/// An IPv4 address in dotted form or a bracketed IPv6 address (a `Host` value or authority).
const IP_LITERAL: &str = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]+\]";

/// What the runtime sees of a captured run's TLS connection; `None` for a plain one.
pub fn tls_of(run: &crate::capture::model::ProbeRun) -> Option<rsh_base::TlsSummary> {
    run.tls.first().map(|t| rsh_base::TlsSummary {
        version: t.version.clone(),
        cipher_suite: t.cipher_suite.clone(),
        sni: t.sni.clone(),
        alpn: t.alpn.clone(),
    })
}

/// `fields`: which facts each form field takes values of ([`field_facts`]); `facts`: the
/// persona of the instance the request was captured from.
pub(crate) fn features(
    e: &ExchangeView,
    run: &RunView,
    fields: &FieldFacts,
    facts: &BTreeMap<String, Vec<String>>,
) -> Vec<Feature> {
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
        last_resort: false,
    });
    // Ranked after what the request says: it separates answers only when the same request
    // was answered differently in the clear and over TLS (a redirect's scheme, say).
    let tls = !run.run.tls.is_empty();
    out.push(Feature {
        cond: ConditionSpec::Tls(tls),
        rank: 4,
        label: if tls { "over TLS" } else { "in the clear" }.to_owned(),
        header_value: None,
        last_resort: false,
    });
    for a in &e.view.anomalies {
        out.push(Feature {
            cond: ConditionSpec::Anomaly(a.clone()),
            rank: 1,
            label: format!("anomaly {a}"),
            header_value: None,
            last_resort: false,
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
            last_resort: false,
        });
        // The declared length of a body sent in full says how long what the client typed is,
        // never what it typed: no answer follows from it.
        let own_length = n.eq_ignore_ascii_case(b"content-length")
            && e.body_complete
            && std::str::from_utf8(v.trim_ascii())
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                == Some(e.view.body.len());
        if own_length {
            continue;
        }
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
                last_resort: false,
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
                last_resort: false,
            });
        }
    }
    let body_from = e.tx.end.saturating_sub(e.view.body.len());
    let at = |r: &Range<usize>| Some(body_from + r.start..body_from + r.end);
    for (name, value) in form_values(&e.view) {
        let field = |present, value: Option<BytesMatchSpec>, fact: Vec<String>| {
            ConditionSpec::Field(FieldCondSpec {
                from: FieldFromSpec::Form,
                name: ByteLit(name.clone()),
                present,
                value,
                fact,
            })
        };
        let shown = String::from_utf8_lossy(&name).into_owned();
        let mut push = |cond, rank, label: String, last_resort| {
            out.push(Feature {
                cond,
                rank,
                label,
                header_value: None,
                last_resort,
            });
        };
        push(
            field(Some(true), None, Vec::new()),
            3,
            format!("form field {shown}"),
            false,
        );
        let equals = |b: &[u8]| BytesMatchSpec {
            equals: Some(ByteLit(b.to_vec())),
            ..BytesMatchSpec::default()
        };
        if value.is_empty() {
            push(
                field(None, Some(equals(b"")), Vec::new()),
                3,
                format!("empty form field {shown}"),
                false,
            );
        }
        let address = value.contains(&b'@');
        if address {
            let holds_at = BytesMatchSpec {
                contains: Some(ByteLit(b"@".to_vec())),
                ..BytesMatchSpec::default()
            };
            push(
                field(None, Some(holds_at), Vec::new()),
                3,
                format!("form field {shown} holding @"),
                false,
            );
        }
        if let Some(keys) = fields.get(&(name.clone(), address))
            && keys.iter().any(|k| {
                facts
                    .get(k)
                    .is_some_and(|vs| vs.iter().any(|v| v.as_bytes() == value.as_slice()))
            })
        {
            let keys: Vec<String> = keys.iter().cloned().collect();
            let label = format!("form field {shown} among {}", keys.join(", "));
            push(field(None, None, keys), 3, label, false);
        }
        let written = form_fields(&e.view.body)
            .into_iter()
            .find(|f| f.name == name)
            .is_some_and(|f| !tainted(at(&f.raw)));
        if written && !value.is_empty() && value.len() <= MAX_WRITTEN_VALUE {
            let label = format!("form field {shown} = {}", String::from_utf8_lossy(&value));
            push(
                field(None, Some(equals(&value)), Vec::new()),
                5,
                label,
                true,
            );
        }
    }
    if let Some((name, range)) = method_name(&e.view.body)
        && !tainted(at(&range))
    {
        let regex = format!(
            "(?-u)<methodName>\\s*{}\\s*</methodName>",
            regex_bytes(name)
        );
        out.push(Feature {
            cond: ConditionSpec::Body(rsh_profile::spec::BodyCondSpec {
                length: None,
                content: Some(BytesMatchSpec {
                    regex: Some(regex),
                    ..BytesMatchSpec::default()
                }),
            }),
            rank: 3,
            label: format!("XML-RPC method {}", String::from_utf8_lossy(name)),
            header_value: None,
            last_resort: false,
        });
    }
    if !is_form(&e.view) && !tainted(Some(body_from..e.tx.end)) {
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
            last_resort: true,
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
        last_resort: false,
    });
    out
}
