//! The connection policy (`connection_policy`, an `rsh_http::ConnPolicy`) derived from the
//! reference captures (rule R1): head size limits, early rejection of a request line, the
//! version syntax, the initial and header timeouts, lingering close, the request maximum per
//! connection and the answer to a client half close.
//!
//! Every value is computed from runs of the reference; a behaviour the captures do not show is
//! left at the engine's default and reported as not derived. Where the captures only bracket a
//! value (a limit between the largest size accepted and the smallest size refused), the
//! compiler takes the lower end, the largest size the reference was seen to accept, and the
//! report gives the bracket.

use std::collections::BTreeMap;

use rsh_http::{
    ByteClass, ByteSet, ConnPolicy, HalfClosePolicy, HeaderTimerStart, LingerOnClose, LingerPolicy,
    OnHalfClose, OnTimeout, Parsed, RequestLineRules, ResponseContext, ResponseLimits,
    ResponseParse, SignatureAction, TimeoutRule, VersionSyntax, parse_request, parse_response,
};
use serde::Serialize;

use crate::capture::model::{Dir, OutcomeKind, Party};
use crate::capture::view::RunView;
use crate::compiler::request::{ExchangeView, Tail, send_bounds, split_exchanges};
use crate::compiler::{FlowReport, Source};
use crate::corpus::TransportKind;

/// Kind of the reports of derived values.
pub const DERIVED: &str = "connection-policy";
/// Kind of the reports of values the captures do not determine.
pub const NOT_DERIVED: &str = "connection-policy-unknown";

/// Most responses read from one run.
const MAX_RESPONSES: usize = 512;

/// The policy and how each value was obtained.
#[derive(Clone, Debug)]
pub struct Derived {
    /// The engine's default with every derived value applied.
    pub policy: ConnPolicy,
    /// The derived values only, as they go into `connection_policy`.
    pub json: serde_json::Map<String, serde_json::Value>,
    pub reports: Vec<FlowReport>,
}

/// One response of a run.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Resp {
    status: Option<u16>,
    status_line: Vec<u8>,
    body_len: usize,
}

impl Resp {
    /// What two answers must share to count as the same answer: status line and body length.
    fn key(&self) -> (&[u8], usize) {
        (&self.status_line, self.body_len)
    }
}

/// A reference run with its requests and answers as the default engine reads them.
struct RunFacts<'a> {
    label: String,
    run: &'a RunView,
    ex: Vec<ExchangeView>,
    tail: Option<Tail>,
    resp: Vec<Resp>,
    server_closed: bool,
    fin: bool,
}

impl RunFacts<'_> {
    fn connect_us(&self) -> u64 {
        self.run.run.timing.connect_us.unwrap_or(0)
    }

    fn first_tx_us(&self) -> Option<u64> {
        self.run
            .run
            .events
            .iter()
            .filter(|e| e.dir == Dir::Tx)
            .map(|e| e.t_us)
            .min()
    }

    fn last_rx_us(&self) -> Option<u64> {
        self.run
            .run
            .events
            .iter()
            .filter(|e| e.dir == Dir::Rx)
            .map(|e| e.t_us)
            .max()
    }

    /// Bytes of request `k` (an unparseable exchange or the tail: up to the end of the
    /// stream).
    fn request_bytes(&self, k: usize) -> &[u8] {
        let r = match self.ex.get(k) {
            Some(e) => e.tx.clone(),
            None => match &self.tail {
                Some(t) if k == self.ex.len() => t.tx.clone(),
                _ => 0..0,
            },
        };
        self.run.tx.get(r).unwrap_or(&[])
    }

    /// The client ended its sending side (a `shutdown` or `close` step) before the server
    /// closed: the server's close may answer the client's, so it shows no timeout or linger.
    fn client_ended_first(&self) -> bool {
        let end = self.run.run.outcome.t_us;
        self.run
            .run
            .steps
            .iter()
            .any(|s| (s.kind == "shutdown" || s.kind == "close") && s.t_start_us <= end)
    }

    /// Requests the run sent: delimited exchanges, then the tail.
    fn requests(&self) -> usize {
        self.ex.len() + usize::from(self.tail.is_some())
    }

    /// Whether request `k` got the run's last answer, a refusal of the request itself, and
    /// the server then closed. Refusals: the statuses HTTP defines for a request the server
    /// will not read (400 Bad Request, 413 Content Too Large, 414 URI Too Long, RFC 9110;
    /// 431 Request Header Fields Too Large, RFC 6585); a 404 or 405 answers a request read.
    /// A 413 to a request that declares a body refuses the body (RFC 9110 §15.5.14), not its
    /// head: it says nothing about the size of heads.
    fn closing_reject(&self, k: usize) -> bool {
        let refuses_body = self.resp.get(k).and_then(|r| r.status) == Some(413)
            && self
                .ex
                .get(k)
                .is_some_and(|e| declares_body(&e.view.headers));
        !refuses_body
            && self.server_closed
            && k + 1 == self.resp.len()
            && self
                .resp
                .get(k)
                .and_then(|r| r.status)
                .is_some_and(|s| matches!(s, 400 | 413 | 414 | 431))
    }
}

/// Whether the header lines declare a request body.
fn declares_body(headers: &[(bytes::Bytes, bytes::Bytes)]) -> bool {
    headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case(b"transfer-encoding")
            || (n.eq_ignore_ascii_case(b"content-length") && v.as_ref() != b"0")
    })
}

/// Final responses in `rx`, in order (interim ones belong to the response after them).
fn responses(rx: &[u8], ex: &[ExchangeView], at_eof: bool) -> Vec<Resp> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let limits = ResponseLimits::default();
    while pos < rx.len() && out.len() < MAX_RESPONSES {
        let method = ex.get(out.len()).map(|e| e.view.method.as_ref());
        let ctx = ResponseContext {
            head_request: method == Some(b"HEAD"),
            connect_request: method == Some(b"CONNECT"),
            at_eof,
        };
        let rest = rx.get(pos..).unwrap_or(&[]);
        match parse_response(rest, &ctx, &limits) {
            ResponseParse::Complete { response, consumed } => {
                out.push(Resp {
                    status: response.head.status_code,
                    status_line: response.head.status_line.as_slice().to_vec(),
                    body_len: response.body.raw.as_slice().len(),
                });
                if consumed == 0 || matches!(response.framing, rsh_http::ResponseFraming::Tunnel) {
                    break;
                }
                pos = pos.saturating_add(consumed);
            }
            ResponseParse::Incomplete | ResponseParse::Invalid { .. } => break,
        }
    }
    out
}

/// Whether a probe is HTTP over TCP to a plain-text service (what the compiler compiles).
fn http_tcp(s: &Source, m: &crate::analysis::model::ProbeModel) -> bool {
    if m.transport != TransportKind::Tcp {
        return false;
    }
    let tls = s
        .analysis
        .probes
        .iter()
        .any(|p| p.service == m.service && p.transport == TransportKind::Tls)
        || s.captures.meta.iter().any(|x| {
            x.target
                .services
                .get(&m.service)
                .is_some_and(|svc| svc.sni.is_some())
        });
    !tls
}

fn facts<'a>(sources: &'a [Source], policy: &ConnPolicy) -> Vec<RunFacts<'a>> {
    let mut out = Vec::new();
    for s in sources {
        for m in &s.analysis.probes {
            if !http_tcp(s, m) {
                continue;
            }
            for r in s.captures.runs_of(&m.probe) {
                let (ex, tail) = split_exchanges(&r.tx, &send_bounds(&r.run), policy);
                let server_closed =
                    matches!(r.run.outcome.kind, OutcomeKind::Fin | OutcomeKind::Rst)
                        && r.run.outcome.by == Party::Server;
                let resp = responses(&r.rx, &ex, server_closed);
                out.push(RunFacts {
                    label: format!("{}/{}", s.analysis.corpus.set, m.probe),
                    run: r,
                    ex,
                    tail,
                    resp,
                    server_closed,
                    fin: r.run.outcome.kind == OutcomeKind::Fin
                        && r.run.outcome.by == Party::Server,
                });
            }
        }
    }
    out
}

/// Head sizes as the engine measures them (line limits count the terminator).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct HeadSize {
    request_line: usize,
    header_line: usize,
    headers: usize,
    head: usize,
}

fn head_size(b: &[u8]) -> HeadSize {
    let line_end = |from: usize| -> usize {
        b.get(from..)
            .and_then(|r| r.iter().position(|&c| c == b'\n'))
            .map_or(b.len(), |i| from.saturating_add(i).saturating_add(1))
    };
    let mut pos = 0usize;
    loop {
        if b.get(pos..pos.saturating_add(2)) == Some(&b"\r\n"[..]) {
            pos += 2;
        } else if b.get(pos) == Some(&b'\n') {
            pos += 1;
        } else {
            break;
        }
    }
    let e = line_end(pos);
    let request_line = e.saturating_sub(pos);
    pos = e;
    let mut header_line = 0usize;
    let mut headers = 0usize;
    while pos < b.len() {
        let e = line_end(pos);
        let l = b.get(pos..e).unwrap_or(&[]);
        if l == b"\r\n" || l == b"\n" {
            pos = e;
            break;
        }
        header_line = header_line.max(e.saturating_sub(pos));
        headers += 1;
        pos = e;
    }
    HeadSize {
        request_line,
        header_line,
        headers,
        head: pos,
    }
}

/// One answered request, for the limits.
struct Obs<'a> {
    label: &'a str,
    size: HeadSize,
    answer: &'a Resp,
    closing_reject: bool,
}

/// Which head limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Metric {
    RequestLine,
    HeaderLine,
    Head,
    Headers,
}

impl Metric {
    fn of(self, s: &HeadSize) -> usize {
        match self {
            Metric::RequestLine => s.request_line,
            Metric::HeaderLine => s.header_line,
            Metric::Head => s.head,
            Metric::Headers => s.headers,
        }
    }

    fn field(self) -> &'static str {
        match self {
            Metric::RequestLine => "max_request_line",
            Metric::HeaderLine => "max_header_line",
            Metric::Head => "max_head",
            Metric::Headers => "max_headers",
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Metric::Headers => "header lines",
            _ => "bytes",
        }
    }

    fn get(self, l: &rsh_http::Limits) -> usize {
        match self {
            Metric::RequestLine => l.max_request_line,
            Metric::HeaderLine => l.max_header_line,
            Metric::Head => l.max_head,
            Metric::Headers => l.max_headers,
        }
    }

    fn set(self, l: &mut rsh_http::Limits, v: usize) {
        match self {
            Metric::RequestLine => l.max_request_line = v,
            Metric::HeaderLine => l.max_header_line = v,
            Metric::Head => l.max_head = v,
            Metric::Headers => l.max_headers = v,
        }
    }
}

/// A limit the captures show: the largest size accepted, the smallest refused, the answer.
struct Bracket {
    accepted: usize,
    refused: usize,
    status_line: String,
    refused_by: Vec<String>,
    answer: (Vec<u8>, usize),
}

/// The limit of `metric` among `pool`: the request with the largest size must have been
/// refused (an error answer after which the reference closed), and every request above the
/// largest size answered otherwise got that same answer. The same answer below that size is
/// left to a later limit (one refusal page often serves several limits).
fn bracket(pool: &[&Obs<'_>], metric: Metric) -> Option<Bracket> {
    let top = pool.iter().max_by_key(|o| metric.of(&o.size))?;
    if !top.closing_reject {
        return None;
    }
    let key = top.answer.key();
    let same = |o: &Obs<'_>| o.closing_reject && o.answer.key() == key;
    let accepted = pool
        .iter()
        .filter(|o| !same(o))
        .map(|o| metric.of(&o.size))
        .max()
        .unwrap_or(0);
    let above: Vec<&&Obs<'_>> = pool
        .iter()
        .filter(|o| metric.of(&o.size) > accepted)
        .collect();
    let refused = above.iter().map(|o| metric.of(&o.size)).min()?;
    // A single refused size with nothing accepted is no bracket.
    if accepted == 0 {
        return None;
    }
    let mut refused_by: Vec<String> = above.iter().map(|o| o.label.to_owned()).collect();
    refused_by.sort();
    refused_by.dedup();
    Some(Bracket {
        accepted,
        refused,
        status_line: String::from_utf8_lossy(&top.answer.status_line)
            .trim_end()
            .to_owned(),
        refused_by,
        answer: (key.0.to_vec(), key.1),
    })
}

fn report(kind: &str, detail: String) -> FlowReport {
    FlowReport {
        kind: kind.to_owned(),
        detail,
    }
}

fn names(v: &[String]) -> String {
    const SHOWN: usize = 6;
    let mut s = v.iter().take(SHOWN).cloned().collect::<Vec<_>>().join(", ");
    if v.len() > SHOWN {
        s.push_str(&format!(" and {} more", v.len() - SHOWN));
    }
    s
}

/// Head size limits (engine check order: request line, header line, head, header count).
fn derive_limits(runs: &[RunFacts<'_>], limits: &mut rsh_http::Limits, out: &mut Vec<FlowReport>) {
    let mut obs: Vec<Obs<'_>> = Vec::new();
    for f in runs {
        for k in 0..f.requests().min(f.resp.len()) {
            let Some(answer) = f.resp.get(k) else {
                continue;
            };
            obs.push(Obs {
                label: &f.label,
                size: head_size(f.request_bytes(k)),
                answer,
                closing_reject: f.closing_reject(k),
            });
        }
    }
    let mut derived: Vec<(Metric, usize)> = Vec::new();
    let mut answers: Vec<(Vec<u8>, usize)> = Vec::new();
    for metric in [
        Metric::RequestLine,
        Metric::HeaderLine,
        Metric::Head,
        Metric::Headers,
    ] {
        // Requests a limit derived before already explains are not evidence for this one.
        let pool: Vec<&Obs<'_>> = obs
            .iter()
            .filter(|o| derived.iter().all(|(m, l)| m.of(&o.size) <= *l))
            .collect();
        let default = metric.get(limits);
        match bracket(&pool, metric) {
            Some(b) => {
                metric.set(limits, b.accepted);
                derived.push((metric, b.accepted));
                answers.push(b.answer.clone());
                out.push(report(
                    DERIVED,
                    format!(
                        "limits.{} = {} {} (largest accepted {}, smallest refused {}: {} from {}); the answer is the route of the limit anomaly",
                        metric.field(),
                        b.accepted,
                        metric.unit(),
                        b.accepted,
                        b.refused,
                        b.status_line,
                        names(&b.refused_by)
                    ),
                ));
            }
            None => {
                let largest = pool
                    .iter()
                    .filter(|o| !o.closing_reject)
                    .map(|o| metric.of(&o.size))
                    .max()
                    .unwrap_or(0);
                // Requests refused by a limit derived before must reach it: the engine checks
                // limits as the head streams in, so this one must not fire first on them.
                let reached = obs
                    .iter()
                    .filter(|o| o.closing_reject && derived.iter().any(|(m, l)| m.of(&o.size) > *l))
                    .max_by_key(|o| metric.of(&o.size));
                if let Some(o) = reached
                    && metric.of(&o.size) > default.max(largest)
                {
                    let v = metric.of(&o.size);
                    metric.set(limits, v);
                    out.push(report(
                        DERIVED,
                        format!(
                            "limits.{} = {v} {}: no refusal by this limit observed; raised to the size of {} (refused by another limit), so that this one does not fire first",
                            metric.field(),
                            metric.unit(),
                            o.label
                        ),
                    ));
                } else if largest > default {
                    metric.set(limits, largest);
                    out.push(report(
                        DERIVED,
                        format!(
                            "limits.{} = {largest} {}: no refusal observed, raised to the largest size accepted",
                            metric.field(),
                            metric.unit()
                        ),
                    ));
                } else {
                    out.push(report(
                        NOT_DERIVED,
                        format!(
                            "limits.{}: no refusal observed (largest accepted {largest} {}); engine default {default}",
                            metric.field(),
                            metric.unit()
                        ),
                    ));
                }
            }
        }
    }
    // The refusal of a limit given to a request within every derived limit: some other
    // rule of the reference (answered by the request's own route).
    let mut other: Vec<String> = obs
        .iter()
        .filter(|o| derived.iter().all(|(m, l)| m.of(&o.size) <= *l))
        .filter(|o| {
            o.closing_reject
                && answers
                    .iter()
                    .any(|a| a.0.as_slice() == o.answer.key().0 && a.1 == o.answer.key().1)
        })
        .map(|o| o.label.to_owned())
        .collect();
    other.sort();
    other.dedup();
    if !other.is_empty() {
        out.push(report(
            NOT_DERIVED,
            format!(
                "requests within every derived limit got a limit refusal ({}): a size rule the engine's limits do not express; each keeps its own route",
                names(&other)
            ),
        ));
    }
    if !derived.is_empty() {
        out.push(report(
            NOT_DERIVED,
            "limits.line_cutoff and limits.count_terminator: not observable (every oversized line was sent in one write and the sizes only bracket the limit); engine defaults (exceeded, terminator counted)".into(),
        ));
    }
}

/// A request the reference answered although the engine (with `policy`) delimits no request
/// there: the reference rejected it before the head ended.
fn early_answers(runs: &[RunFacts<'_>]) -> Vec<(usize, usize)> {
    runs.iter()
        .enumerate()
        .filter(|(_, f)| f.tail.as_ref().is_some_and(|t| t.incomplete) && f.resp.len() > f.ex.len())
        .map(|(i, f)| (i, f.ex.len()))
        .collect()
}

/// Requests the engine (with the base policy) reads as requests that the reference answered
/// with a 400 as its last answer before it closed: `(run, request)`.
fn refusals(runs: &[RunFacts<'_>]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (i, f) in runs.iter().enumerate() {
        if !f.server_closed {
            continue;
        }
        let Some(k) = f.resp.len().checked_sub(1) else {
            continue;
        };
        if f.ex.get(k).is_some_and(|e| e.parsed)
            && f.resp.get(k).is_some_and(|a| a.status == Some(400))
        {
            out.push((i, k));
        }
    }
    out
}

/// Labels of the refused requests that the grammar `rules` rejects (the engine then hands
/// them to the handler as unparseable, as the request before them was read).
fn refusals_rejected(
    runs: &[RunFacts<'_>],
    refused: &[(usize, usize)],
    base: &ConnPolicy,
    rules: &[Rule],
) -> Vec<String> {
    let mut p = base.clone();
    let mut r = RequestLineRules::default();
    for x in rules {
        x.apply(&mut r);
    }
    p.non_http.request_line_rules = Some(r);
    let mut out = Vec::new();
    for &(i, k) in refused {
        let Some(f) = runs.get(i) else { continue };
        let (ex, _) = split_exchanges(&f.run.tx, &send_bounds(&f.run.run), &p);
        let before_kept = (0..k).all(|j| {
            ex.get(j)
                .zip(f.ex.get(j))
                .is_some_and(|(a, b)| a.parsed == b.parsed && a.tx == b.tx)
        });
        if before_kept && ex.get(k).is_some_and(|e| !e.parsed && !e.is_limit()) {
            out.push(f.label.clone());
        }
    }
    out
}

/// A request-line grammar component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    /// Method bytes: visible ASCII and obs-text (no control, no space).
    MethodNoCtl,
    /// Method bytes: `tchar` (RFC 9110 token).
    MethodTchar,
    /// Method bytes: `tchar` without lower-case letters.
    MethodTcharUpper,
    /// Only SP separates the tokens (HTAB is an ordinary byte of the part it is in).
    SeparatorSp,
    CrRequiresLf,
    NoMissingTarget,
    NoMissingVersion,
    NoLeadingEmptyLines,
}

impl Rule {
    fn is_method(self) -> bool {
        matches!(
            self,
            Rule::MethodNoCtl | Rule::MethodTchar | Rule::MethodTcharUpper
        )
    }

    fn apply(self, r: &mut RequestLineRules) {
        match self {
            Rule::MethodNoCtl => {
                r.method = Some(ByteSet::classes(&[ByteClass::Vchar, ByteClass::ObsText]));
            }
            Rule::MethodTchar => r.method = Some(ByteSet::classes(&[ByteClass::Tchar])),
            Rule::MethodTcharUpper => {
                r.method = Some(ByteSet {
                    classes: vec![ByteClass::Tchar],
                    except: (b'a'..=b'z').collect::<Vec<u8>>().into(),
                    ..ByteSet::default()
                });
            }
            Rule::SeparatorSp => r.separator = Some(ByteSet::of(&b" "[..])),
            Rule::CrRequiresLf => r.cr_requires_lf = true,
            Rule::NoMissingTarget => r.allow_missing_target = false,
            Rule::NoMissingVersion => r.allow_missing_version = false,
            Rule::NoLeadingEmptyLines => r.leading_empty_lines = false,
        }
    }

    fn text(self) -> &'static str {
        match self {
            Rule::MethodNoCtl => "method bytes: visible ASCII and obs-text",
            Rule::MethodTchar => "method bytes: tchar",
            Rule::MethodTcharUpper => "method bytes: tchar without lower-case letters",
            Rule::SeparatorSp => "only SP separates the request-line tokens",
            Rule::CrRequiresLf => "a CR must be followed by LF",
            Rule::NoMissingTarget => "a line ending after the method is refused",
            Rule::NoMissingVersion => "a line ending after the target is refused",
            Rule::NoLeadingEmptyLines => "no empty line before the request line",
        }
    }
}

/// Evaluates a request-line grammar: early answers it explains, and requests the reference
/// accepted that it would refuse.
fn eval_rules(
    runs: &[RunFacts<'_>],
    early: &[(usize, usize)],
    base: &ConnPolicy,
    rules: &[Rule],
) -> (Vec<usize>, Vec<String>) {
    let mut p = base.clone();
    let mut r = RequestLineRules::default();
    for x in rules {
        x.apply(&mut r);
    }
    p.non_http.request_line_rules = Some(r);
    let mut explained = Vec::new();
    for (n, &(i, k)) in early.iter().enumerate() {
        let Some(f) = runs.get(i) else { continue };
        let (ex, _) = split_exchanges(&f.run.tx, &send_bounds(&f.run.run), &p);
        if ex.len() == k + 1 && ex.get(k).is_some_and(|e| !e.parsed && !e.is_limit()) {
            explained.push(n);
        }
    }
    let mut broken = Vec::new();
    for f in runs {
        // Requests the reference answered as requests: not with 400, the generic refusal.
        let accepted: Vec<usize> = (0..f.ex.len().min(f.resp.len()))
            .filter(|&k| {
                f.ex.get(k).is_some_and(|e| e.parsed)
                    && f.resp.get(k).is_some_and(|a| a.status != Some(400))
            })
            .collect();
        if accepted.is_empty() {
            continue;
        }
        let (ex, _) = split_exchanges(&f.run.tx, &send_bounds(&f.run.run), &p);
        if accepted
            .iter()
            .any(|&k| ex.get(k).is_none_or(|e| !e.parsed))
            && !broken.contains(&f.label)
        {
            broken.push(f.label.clone());
        }
    }
    (explained, broken)
}

/// The request-line grammar: the smallest set of components that explains the early answers
/// without refusing a request the reference accepted (greedy; broader method sets first).
fn derive_rules(
    runs: &[RunFacts<'_>],
    base: &ConnPolicy,
    out: &mut Vec<FlowReport>,
) -> Option<RequestLineRules> {
    let early = early_answers(runs);
    if early.is_empty() {
        out.push(report(
            NOT_DERIVED,
            "non_http.request_line_rules: no request answered before its head ended".into(),
        ));
    }
    let all = [
        Rule::MethodNoCtl,
        Rule::MethodTchar,
        Rule::MethodTcharUpper,
        Rule::CrRequiresLf,
        Rule::NoMissingTarget,
        Rule::NoMissingVersion,
        Rule::NoLeadingEmptyLines,
    ];
    let mut chosen: Vec<Rule> = Vec::new();
    let mut explained: Vec<usize> = Vec::new();
    while !early.is_empty() {
        let mut best: Option<(Rule, Vec<usize>)> = None;
        for &c in &all {
            if chosen.contains(&c) || (c.is_method() && chosen.iter().any(|x| x.is_method())) {
                continue;
            }
            let mut trial = chosen.clone();
            trial.push(c);
            let (ex, broken) = eval_rules(runs, &early, base, &trial);
            if !broken.is_empty() || ex.len() <= explained.len() {
                continue;
            }
            if best.as_ref().is_none_or(|(_, b)| ex.len() > b.len()) {
                best = Some((c, ex));
            }
        }
        match best {
            Some((c, ex)) => {
                chosen.push(c);
                explained = ex;
            }
            None => break,
        }
        if explained.len() == early.len() {
            break;
        }
    }
    // Requests the engine reads as requests but the reference refused (a closing 400), told
    // from the requests it accepted by a grammar component that no early answer shows.
    let refused = refusals(runs);
    let mut by_refusal: Vec<String> = Vec::new();
    for c in [Rule::SeparatorSp] {
        if refused.is_empty() || chosen.contains(&c) {
            continue;
        }
        let mut trial = chosen.clone();
        trial.push(c);
        let (ex, broken) = eval_rules(runs, &early, base, &trial);
        if !broken.is_empty() || ex.len() < explained.len() {
            continue;
        }
        let hit = refusals_rejected(runs, &refused, base, &trial);
        if hit.is_empty() {
            continue;
        }
        chosen.push(c);
        explained = ex;
        by_refusal.extend(hit);
    }
    by_refusal.sort();
    by_refusal.dedup();
    let label = |n: &usize| {
        early
            .get(*n)
            .and_then(|(i, _)| runs.get(*i))
            .map(|f| f.label.clone())
            .unwrap_or_default()
    };
    let mut unexplained: Vec<String> = (0..early.len())
        .filter(|n| !explained.contains(n))
        .map(|n| label(&n))
        .collect();
    unexplained.sort();
    unexplained.dedup();
    if !unexplained.is_empty() {
        out.push(report(
            NOT_DERIVED,
            format!(
                "request line rejected before the head ended, not explained by any grammar component: {}",
                names(&unexplained)
            ),
        ));
    }
    if chosen.is_empty() {
        return None;
    }
    let mut by: Vec<String> = explained.iter().map(label).collect();
    by.sort();
    by.dedup();
    let refusal_note = if by_refusal.is_empty() {
        String::new()
    } else {
        format!(
            "; the reference refused with a closing 400 requests only the grammar tells from accepted ones: {}",
            names(&by_refusal)
        )
    };
    out.push(report(
        DERIVED,
        format!(
            "non_http.request_line_rules: {} (the reference answers before the head ends: {}{refusal_note}; no request it accepted breaks them)",
            chosen.iter().map(|r| r.text()).collect::<Vec<_>>().join("; "),
            names(&by)
        ),
    ));
    let mut r = RequestLineRules::default();
    for x in &chosen {
        x.apply(&mut r);
    }
    Some(r)
}

/// `HTTP/` DIGIT `.` DIGIT.
fn canonical_version(v: &[u8]) -> bool {
    v.len() == 8
        && v.starts_with(b"HTTP/")
        && v.get(5).is_some_and(u8::is_ascii_digit)
        && v.get(6) == Some(&b'.')
        && v.get(7).is_some_and(u8::is_ascii_digit)
}

/// The version syntax that agrees best with the answers to non-canonical version tokens
/// (a 400 answer: not read as a version; any other: read as one).
fn derive_version(
    runs: &[RunFacts<'_>],
    base: &ConnPolicy,
    out: &mut Vec<FlowReport>,
) -> VersionSyntax {
    let mut samples: BTreeMap<Vec<u8>, (Vec<u8>, bool, String)> = BTreeMap::new();
    for f in runs {
        for (k, e) in f.ex.iter().enumerate() {
            if !e.parsed || e.view.version.is_empty() || canonical_version(&e.view.version) {
                continue;
            }
            let Some(a) = f.resp.get(k) else { continue };
            let accepted = a.status.is_some_and(|s| s != 400);
            samples
                .entry(e.view.version.to_vec())
                .or_insert_with(|| (f.request_bytes(k).to_vec(), accepted, f.label.clone()));
        }
    }
    let default = VersionSyntax::default();
    if samples.is_empty() {
        out.push(report(
            NOT_DERIVED,
            "parse.version: no non-canonical version token captured".into(),
        ));
        return default;
    }
    let disagree = |syn: VersionSyntax| -> Vec<String> {
        let mut p = base.clone();
        p.parse.version = syn;
        samples
            .iter()
            .filter(|(_, (bytes, accepted, _))| {
                let parsed = match parse_request(bytes, &p) {
                    Parsed::Request { request, .. } => request.head.parsed_version.is_some(),
                    _ => false,
                };
                parsed != *accepted
            })
            .map(|(tok, _)| String::from_utf8_lossy(tok).into_owned())
            .collect()
    };
    let mut best = (default, disagree(default));
    for case in [false, true] {
        for digits in 1..=3u8 {
            for lz in [true, false] {
                if digits == 1 && !lz {
                    continue;
                }
                let syn = VersionSyntax {
                    case_insensitive_name: case,
                    max_digits: digits,
                    leading_zeros: lz,
                };
                let d = disagree(syn);
                if d.len() < best.1.len() {
                    best = (syn, d);
                }
            }
        }
    }
    let (syn, d) = best;
    let tokens: Vec<String> = samples
        .iter()
        .map(|(t, (_, a, _))| {
            format!(
                "{} {}",
                String::from_utf8_lossy(t),
                if *a { "read" } else { "refused" }
            )
        })
        .collect();
    if syn == default && d.is_empty() {
        out.push(report(
            DERIVED,
            format!(
                "parse.version = engine default (case-insensitive name {}, {} digit(s), leading zeros {}): it reads and refuses as the reference did ({})",
                syn.case_insensitive_name,
                syn.max_digits,
                syn.leading_zeros,
                tokens.join(", ")
            ),
        ));
    }
    if syn != default {
        out.push(report(
            DERIVED,
            format!(
                "parse.version = case-insensitive name {}, {} digit(s), leading zeros {} (from {})",
                syn.case_insensitive_name,
                syn.max_digits,
                syn.leading_zeros,
                tokens.join(", ")
            ),
        ));
    }
    if !d.is_empty() {
        out.push(report(
            NOT_DERIVED,
            format!(
                "parse.version: the engine's version syntax cannot express the answers to {} (each is answered by its exact route)",
                d.join(", ")
            ),
        ));
    }
    syn
}

/// Empty lines (CRLF or bare LF) at the start of a request.
fn leading_lines(mut b: &[u8]) -> usize {
    let mut n = 0usize;
    while let Some(rest) = b.strip_prefix(b"\r\n").or_else(|| b.strip_prefix(b"\n")) {
        b = rest;
        n = n.saturating_add(1);
    }
    n
}

/// The most empty lines the reference skips before a request line: derived when it answered a
/// request preceded by some, and refused (and closed) one preceded by more. Refusing any at
/// all is a matter of the request-line grammar, not of this limit.
fn derive_leading_lines(
    runs: &[RunFacts<'_>],
    limits: &mut rsh_http::Limits,
    out: &mut Vec<FlowReport>,
) {
    // (empty lines, refused, probe, status line) of every answered first request that had some.
    let obs: Vec<(usize, bool, &str, &[u8])> = runs
        .iter()
        .filter(|f| f.requests() > 0)
        .filter_map(|f| {
            let n = leading_lines(f.request_bytes(0));
            let answer = f.resp.first()?;
            (n > 0).then_some((
                n,
                f.closing_reject(0),
                f.label.as_str(),
                answer.status_line.as_slice(),
            ))
        })
        .collect();
    if obs.is_empty() {
        return;
    }
    let accepted = obs.iter().filter(|o| !o.1).map(|o| o.0).max().unwrap_or(0);
    let refused = obs
        .iter()
        .filter(|o| o.1 && o.0 > accepted)
        .min_by_key(|o| o.0);
    let Some(refused) = refused.filter(|_| accepted > 0) else {
        out.push(report(
            NOT_DERIVED,
            format!(
                "limits.max_leading_empty_lines: {} (largest number of empty lines accepted {accepted}); engine default, no limit",
                if accepted == 0 {
                    "no request with leading empty lines was accepted"
                } else {
                    "no refusal after more empty lines than were accepted"
                }
            ),
        ));
        return;
    };
    limits.max_leading_empty_lines = Some(accepted);
    out.push(report(
        DERIVED,
        format!(
            "limits.max_leading_empty_lines = {accepted} (largest accepted {accepted}, smallest refused {}: {} from {}); the answer is the route of the limit anomaly",
            refused.0,
            String::from_utf8_lossy(refused.3).trim_end(),
            refused.2
        ),
    ));
}

/// A connection the reference ended on an incomplete head.
struct HeadCut {
    /// From the first byte sent, and from the accept, to the answer or the close (µs).
    from_first_us: u64,
    from_accept_us: u64,
    /// From the accept to the first byte sent.
    wait_us: u64,
    /// Answered 408 (else closed without a byte).
    answered: bool,
    /// The request line had ended (leading empty lines do not count).
    line_ended: bool,
}

/// Initial-idle and header timeouts from runs that sent no complete request.
fn derive_timeouts(runs: &[RunFacts<'_>], policy: &mut ConnPolicy, out: &mut Vec<FlowReport>) {
    // Runs that sent nothing.
    let silent: Vec<&RunFacts<'_>> = runs
        .iter()
        .filter(|f| f.run.tx.is_empty() && !f.client_ended_first())
        .collect();
    let closed: Vec<u64> = silent
        .iter()
        .filter(|f| f.fin && f.run.rx.is_empty())
        .map(|f| f.run.run.outcome.t_us.saturating_sub(f.connect_us()))
        .collect();
    let mut initial: Option<u64> = None;
    if let Some(&min) = closed.iter().min() {
        let ms = min / 1000;
        // A client that gave up first must have given up before the timeout.
        let contra: Vec<&str> = silent
            .iter()
            .filter(|f| !f.server_closed)
            .filter(|f| f.run.run.outcome.t_us.saturating_sub(f.connect_us()) / 1000 > ms)
            .map(|f| f.label.as_str())
            .collect();
        if contra.is_empty() {
            policy.timeouts.initial_idle = Some(TimeoutRule::close_after(ms));
            initial = Some(ms);
            out.push(report(
                DERIVED,
                format!(
                    "timeouts.initial_idle = {ms} ms, close without an answer (shortest of {} connection(s) the reference closed without receiving a byte)",
                    closed.len()
                ),
            ));
        } else {
            out.push(report(
                NOT_DERIVED,
                format!(
                    "timeouts.initial_idle: closes after {ms} ms in some runs but stays open longer in {}",
                    contra.join(", ")
                ),
            ));
        }
    } else {
        out.push(report(
            NOT_DERIVED,
            "timeouts.initial_idle: no connection without a request was closed by the reference"
                .into(),
        ));
    }
    // Runs that sent an incomplete head the reference closed: without a byte, or after a
    // 408 (Request Timeout, RFC 9110).
    let closing: Vec<HeadCut> = runs
        .iter()
        .filter(|f| {
            !f.run.tx.is_empty()
                && f.ex.is_empty()
                && f.tail.as_ref().is_some_and(|t| t.incomplete)
                && !f.client_ended_first()
        })
        .filter_map(|f| {
            let answered = f.server_closed && f.resp.first().is_some_and(|r| r.status == Some(408));
            let silent = f.resp.is_empty() && f.fin && f.run.rx.is_empty();
            let end = if answered {
                f.run
                    .run
                    .events
                    .iter()
                    .filter(|e| e.dir == Dir::Rx)
                    .map(|e| e.t_us)
                    .min()?
            } else if silent {
                f.run.run.outcome.t_us
            } else {
                return None;
            };
            let first = f.first_tx_us()?;
            let bytes = f.request_bytes(0);
            let start = bytes
                .iter()
                .take_while(|b| matches!(b, b'\r' | b'\n'))
                .count();
            Some(HeadCut {
                from_first_us: end.saturating_sub(first),
                from_accept_us: end.saturating_sub(f.connect_us()),
                wait_us: first.saturating_sub(f.connect_us()),
                answered,
                line_ended: bytes.get(start..).is_some_and(|b| b.contains(&b'\n')),
            })
        })
        .collect();
    if closing.is_empty() {
        out.push(report(
            NOT_DERIVED,
            "timeouts.header: no incomplete head was closed by the reference".into(),
        ));
        return;
    }
    let answered = closing.iter().filter(|c| c.answered).count();
    let silent = closing.len() - answered;
    // The engine tells the two answers apart by the end of the request line only.
    if answered > 0 && silent > 0 && closing.iter().any(|c| c.answered != c.line_ended) {
        out.push(report(
            NOT_DERIVED,
            "timeouts.header: some incomplete heads were answered 408 and some closed silently, not according to whether the request line had ended".into(),
        ));
        return;
    }
    let spread = |v: &[u64]| {
        let lo = v.iter().min().copied().unwrap_or(0);
        let hi = v.iter().max().copied().unwrap_or(0);
        hi.saturating_sub(lo)
    };
    let from_first: Vec<u64> = closing.iter().map(|c| c.from_first_us).collect();
    let from_accept: Vec<u64> = closing.iter().map(|c| c.from_accept_us).collect();
    let late_first = closing.iter().any(|c| c.wait_us > 50_000);
    let start = if late_first && spread(&from_accept) < spread(&from_first) {
        HeaderTimerStart::Accept
    } else {
        HeaderTimerStart::FirstByte
    };
    let basis = match start {
        HeaderTimerStart::Accept => &from_accept,
        _ => &from_first,
    };
    let ms = basis.iter().min().copied().unwrap_or(0) / 1000;
    // Heads the reference completed and answered must have arrived within the timeout.
    let mut slow: Vec<String> = Vec::new();
    for f in runs {
        let Some(first) = f.first_tx_us() else {
            continue;
        };
        for (k, e) in f.ex.iter().enumerate() {
            if f.resp.get(k).is_none() {
                continue;
            }
            let last =
                e.tx.start
                    .saturating_add(head_size(f.request_bytes(k)).head);
            let sent = f.run.run.steps.iter().find_map(|s| {
                let [a, b] = s.tx?;
                let (a, b) = (
                    usize::try_from(a).unwrap_or(usize::MAX),
                    usize::try_from(b).unwrap_or(usize::MAX),
                );
                (a < last && last <= b).then_some(s.t_end_us)
            });
            let started = match start {
                HeaderTimerStart::Accept => f.connect_us(),
                _ => first,
            };
            if sent.is_some_and(|t| t.saturating_sub(started) / 1000 >= ms)
                && !slow.contains(&f.label)
            {
                slow.push(f.label.clone());
            }
        }
    }
    if !slow.is_empty() {
        out.push(report(
            NOT_DERIVED,
            format!(
                "timeouts.header: incomplete heads were closed after {ms} ms, but {} completed later and were answered (a rate-dependent timeout the captures do not determine)",
                names(&slow)
            ),
        ));
        return;
    }
    // One duration for both answers: the engine has a single header timer.
    let shortest = |answered: bool| {
        closing
            .iter()
            .zip(basis.iter())
            .filter(|(c, _)| c.answered == answered)
            .map(|(_, t)| *t / 1000)
            .min()
    };
    if let (Some(a), Some(b)) = (shortest(true), shortest(false))
        && a.abs_diff(b) > 1_000
    {
        out.push(report(
            NOT_DERIVED,
            format!(
                "timeouts.header: a 408 came after {a} ms and a silent close after {b} ms; the engine has one header timer"
            ),
        ));
        return;
    }
    policy.timeouts.header = Some(TimeoutRule {
        after_ms: ms,
        on_fire: if answered > 0 {
            OnTimeout::Delegate
        } else {
            OnTimeout::Close
        },
    });
    if answered > 0 && silent > 0 {
        policy.timeouts.header_before_request_line = Some(OnTimeout::Close);
    }
    policy.timeouts.header_start = start;
    let start_text = if late_first {
        format!("{start:?}")
    } else {
        format!(
            "{start:?} (every incomplete head was sent at once: first byte and accept are not told apart)"
        )
    };
    let consequence = match (answered, silent) {
        (0, _) => "close without an answer".to_owned(),
        (_, 0) => "answered by the route of the timeout anomaly (408)".to_owned(),
        _ => "answered by the route of the timeout anomaly (408) once the request line has ended, closed without an answer before".to_owned(),
    };
    out.push(report(
        DERIVED,
        format!(
            "timeouts.header = {ms} ms, {consequence}, from {start_text} (shortest of {} incomplete head(s) the reference closed{})",
            closing.len(),
            initial.map_or_else(String::new, |i| format!("; initial idle {i} ms"))
        ),
    ));
}

/// How long after the first byte an answer or a close still counts as made on reading it.
pub(crate) const AT_ONCE_US: u64 = 1_000_000;

/// What one connection says about bytes that cannot start an HTTP request (a binary protocol,
/// an SSH banner): `Some(true)`, the reference went on reading them; `Some(false)`, it answered
/// or closed before a line had ended; `None`, nothing either way.
fn junk_evidence(tx: &[u8], silent: bool, closed: bool, after_us: u64) -> Option<bool> {
    let first = *tx.first()?;
    let token = first.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&first);
    let junk = tx.starts_with(b"SSH-") || !(token || b"\r\n \t".contains(&first));
    if !junk {
        None
    } else if silent && !closed {
        Some(true)
    } else {
        (!tx.contains(&b'\n') && after_us < AT_ONCE_US).then_some(false)
    }
}

/// Whether the reference reads junk as the start of a request. The engine hands bytes with a
/// foreign signature over at once; a server that only reads lines waits for one.
fn derive_sniffing(runs: &[RunFacts<'_>], policy: &mut ConnPolicy, out: &mut Vec<FlowReport>) {
    let (mut waited, mut acted): (Vec<String>, Vec<String>) = Default::default();
    for f in runs.iter().filter(|f| !f.client_ended_first()) {
        let after = f
            .run
            .run
            .outcome
            .t_us
            .saturating_sub(f.first_tx_us().unwrap_or(0));
        let into = match junk_evidence(&f.run.tx, f.run.rx.is_empty(), f.server_closed, after) {
            Some(true) => &mut waited,
            Some(false) => &mut acted,
            None => continue,
        };
        if !into.contains(&f.label) {
            into.push(f.label.clone());
        }
    }
    if waited.is_empty() {
        return;
    }
    if !acted.is_empty() {
        out.push(report(
            NOT_DERIVED,
            format!(
                "non_http.on_signature: the reference went on reading {} and acted before a line ended on {}",
                names(&waited),
                names(&acted)
            ),
        ));
        return;
    }
    policy.non_http.on_signature = SignatureAction::ParseAsHttp;
    out.push(report(
        DERIVED,
        format!(
            "non_http.on_signature = parse_as_http: bytes that cannot start a request were read on, without an answer or a close ({})",
            names(&waited)
        ),
    ));
}

/// Lingering close: how the reference closes when the client's bytes were not all read.
fn derive_linger(
    runs: &[RunFacts<'_>],
    idle_close_us: u64,
    policy: &mut ConnPolicy,
    out: &mut Vec<FlowReport>,
) {
    let mut delayed: Vec<(u64, String)> = Vec::new();
    let mut prompt: Vec<(u64, String)> = Vec::new();
    let mut reset: Vec<String> = Vec::new();
    for f in runs {
        if !f.server_closed || f.resp.is_empty() || f.client_ended_first() {
            continue;
        }
        let k = f.resp.len() - 1;
        let unread = f.requests() > k + 1
            || f.ex.get(k).is_some_and(|e| !e.parsed || !e.body_complete)
            || (k == f.ex.len() && f.tail.is_some());
        if !unread {
            continue;
        }
        if !f.fin {
            reset.push(f.label.clone());
            continue;
        }
        let Some(last_rx) = f.last_rx_us() else {
            continue;
        };
        let gap = f.run.run.outcome.t_us.saturating_sub(last_rx);
        if gap > idle_close_us {
            delayed.push((gap, f.label.clone()));
        } else {
            prompt.push((gap, f.label.clone()));
        }
    }
    if !reset.is_empty() {
        out.push(report(
            NOT_DERIVED,
            format!(
                "linger: the reference resets some connections with unread bytes ({}): no lingering derived",
                names(&reset)
            ),
        ));
        return;
    }
    let labels = |v: &[(u64, String)]| {
        let mut l: Vec<String> = v.iter().map(|x| x.1.clone()).collect();
        l.sort();
        l.dedup();
        l
    };
    if delayed.is_empty() && prompt.is_empty() {
        out.push(report(
            NOT_DERIVED,
            "linger: no connection closed with unread client bytes".into(),
        ));
        return;
    }
    if !prompt.is_empty() {
        // FIN at once: the engine sends FIN first, then drains what the client already sent
        // (closing with unread bytes would reset the connection) for as long as the reference
        // took to close. Lingering longer, while a client keeps sending, is not observable
        // through the lab gateway.
        let ms = prompt
            .iter()
            .map(|x| x.0)
            .max()
            .unwrap_or(0)
            .div_ceil(1000)
            .max(1);
        policy.linger = LingerPolicy {
            on_close: LingerOnClose::WhenUnread,
            close_linger_ms: ms,
            read_timeout_ms: Some(ms),
            max_bytes: None,
            shutdown_first: true,
        };
        let mut detail = format!(
            "linger: when unread, FIN first, then read and discard for at most {ms} ms: the reference sent FIN within {ms} ms of its answer while client bytes were unread ({}); how long it would keep reading a client that goes on sending is not observable through the lab gateway",
            names(&labels(&prompt))
        );
        if !delayed.is_empty() {
            // The engine lingers the same way after every close with unread bytes; the closes
            // the reference delayed are their routes' own (a hang until the observed close).
            detail.push_str(&format!(
                "; {} run(s) closed {}–{} ms after the answer instead ({}): their routes hang until then",
                delayed.len(),
                delayed.iter().map(|x| x.0).min().unwrap_or(0) / 1000,
                delayed.iter().map(|x| x.0).max().unwrap_or(0).div_ceil(1000),
                names(&labels(&delayed))
            ));
        }
        out.push(report(DERIVED, detail));
        return;
    }
    let read_timeout = delayed.iter().map(|x| x.0).min().unwrap_or(0) / 1000;
    let cap = delayed
        .iter()
        .map(|x| x.0)
        .max()
        .unwrap_or(0)
        .div_ceil(1000);
    policy.linger = LingerPolicy {
        on_close: LingerOnClose::WhenUnread,
        close_linger_ms: cap.max(read_timeout),
        read_timeout_ms: Some(read_timeout.max(1)),
        max_bytes: None,
        shutdown_first: false,
    };
    out.push(report(
        DERIVED,
        format!(
            "linger: when unread, read and discard until {} ms without a byte (at most {} ms), FIN after: the reference closed {read_timeout}–{cap} ms after its answer while client bytes were unread ({})",
            read_timeout.max(1),
            cap.max(read_timeout),
            names(&labels(&delayed))
        ),
    ));
}

/// Whether a request asks to close the connection.
fn asks_close(e: &ExchangeView) -> bool {
    e.view.headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case(b"connection")
            && v.split(|&b| b == b',')
                .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"close"))
    })
}

/// The most exchanges per connection: runs whose complete requests the reference answered only
/// in part, closing after an ordinary answer.
fn derive_max_requests(runs: &[RunFacts<'_>], policy: &mut ConnPolicy, out: &mut Vec<FlowReport>) {
    let mut cut: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut most = 0usize;
    for f in runs {
        most = most.max(f.resp.len());
        let n = f.resp.len();
        if n == 0 || !f.fin || f.tail.is_some() || f.ex.len() <= n {
            continue;
        }
        if !f.ex.iter().all(|e| e.parsed && e.body_complete) {
            continue;
        }
        let ordinary = f
            .resp
            .get(n - 1)
            .and_then(|r| r.status)
            .is_some_and(|s| s < 400);
        if ordinary && f.ex.get(n - 1).is_some_and(|e| !asks_close(e)) {
            cut.entry(n).or_default().push(f.label.clone());
        }
    }
    match cut.len() {
        0 => out.push(report(
            NOT_DERIVED,
            format!("max_requests: not reached (at most {most} answers on one connection)"),
        )),
        1 => {
            let Some((&n, labels)) = cut.iter().next() else {
                return;
            };
            if most > n {
                out.push(report(
                    NOT_DERIVED,
                    format!("max_requests: {n} answers then a close in {}, but {most} answers on another connection", names(labels)),
                ));
                return;
            }
            policy.max_requests = Some(u64::try_from(n).unwrap_or(u64::MAX));
            let mut l = labels.clone();
            l.dedup();
            out.push(report(
                DERIVED,
                format!(
                    "max_requests = {n} (the reference answered {n} of more complete requests, then closed: {})",
                    names(&l)
                ),
            ));
        }
        _ => out.push(report(
            NOT_DERIVED,
            format!(
                "max_requests: the reference closes after different numbers of answers ({})",
                cut.keys()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
    }
}

/// The answer to a request whose client half-closed (format-2 `shutdown` steps).
fn derive_half_close(runs: &[RunFacts<'_>], policy: &mut ConnPolicy, out: &mut Vec<FlowReport>) {
    let mut answered: Vec<String> = Vec::new();
    let mut silent: Vec<(u64, String)> = Vec::new();
    for f in runs {
        let Some(sd) = f.run.run.steps.iter().find(|s| s.kind == "shutdown") else {
            continue;
        };
        if f.ex.is_empty() || f.tail.is_some() || !f.ex.iter().all(|e| e.parsed && e.body_complete)
        {
            continue;
        }
        let last_tx = f
            .run
            .run
            .events
            .iter()
            .filter(|e| e.dir == Dir::Tx)
            .map(|e| e.t_us)
            .max()
            .unwrap_or(0);
        if f.resp.len() >= f.ex.len() {
            answered.push(f.label.clone());
        } else if f.resp.is_empty() && f.server_closed {
            silent.push((sd.t_end_us.saturating_sub(last_tx), f.label.clone()));
        }
    }
    answered.sort();
    answered.dedup();
    match (answered.is_empty(), silent.is_empty()) {
        (true, true) => out.push(report(
            NOT_DERIVED,
            "half_close: no request followed by a client half close was captured".into(),
        )),
        (false, true) => out.push(report(
            DERIVED,
            format!(
                "half_close: a request followed by the client's half close is answered (engine default: answer): {}",
                names(&answered)
            ),
        )),
        (true, false) => {
            let gap_ms = silent.iter().map(|x| x.0).max().unwrap_or(0).div_ceil(1000);
            let detect = gap_ms.saturating_add(1);
            policy.half_close = HalfClosePolicy {
                detect_ms: Some(detect),
                on_request: OnHalfClose::Close,
            };
            let mut l: Vec<String> = silent.into_iter().map(|x| x.1).collect();
            l.sort();
            l.dedup();
            out.push(report(
                DERIVED,
                format!(
                    "half_close: a request followed by the client's half close is not answered, the connection is closed (looked for up to {detect} ms after the request): {}",
                    names(&l)
                ),
            ));
        }
        (false, false) => out.push(report(
            NOT_DERIVED,
            format!(
                "half_close: answered in {} but closed without an answer in {}",
                names(&answered),
                names(&silent.into_iter().map(|x| x.1).collect::<Vec<_>>())
            ),
        )),
    }
}

/// What the engine does with an incomplete head when the client half-closes (format-2
/// `shutdown` after part of a head): close without an answer (the engine default), or hand it
/// to the handler (`eof.incomplete_head: delegate`), which answers with the route of the
/// incomplete request.
fn derive_eof(runs: &[RunFacts<'_>], policy: &mut ConnPolicy, out: &mut Vec<FlowReport>) {
    let mut answered: Vec<String> = Vec::new();
    let mut closed: Vec<String> = Vec::new();
    for f in runs {
        let Some(sd) = f.run.run.steps.iter().find(|s| s.kind == "shutdown") else {
            continue;
        };
        if !f.tail.as_ref().is_some_and(|t| t.incomplete) || !f.server_closed {
            continue;
        }
        // Only what the server did after the half close: answers to the requests before the
        // incomplete one do not count.
        let before = f.resp.len().min(f.ex.len());
        let after: Vec<&Resp> = f.resp.iter().skip(before).collect();
        let fin_soon = f.run.run.outcome.t_us >= sd.t_start_us
            && f.run.run.outcome.t_us - sd.t_start_us <= 1_000_000;
        if !after.is_empty() && f.resp.len() == f.ex.len() + 1 {
            answered.push(f.label.clone());
        } else if after.is_empty() && fin_soon {
            closed.push(f.label.clone());
        }
    }
    answered.sort();
    answered.dedup();
    closed.sort();
    closed.dedup();
    match (answered.is_empty(), closed.is_empty()) {
        (true, true) => out.push(report(
            NOT_DERIVED,
            "eof.incomplete_head: no incomplete head followed by a client half close was captured".into(),
        )),
        (true, false) => out.push(report(
            DERIVED,
            format!(
                "eof.incomplete_head = close (engine default): an incomplete head followed by the client's half close is closed without an answer: {}",
                names(&closed)
            ),
        )),
        (false, true) => {
            policy.eof.incomplete_head = rsh_http::OnEof::Delegate;
            out.push(report(
                DERIVED,
                format!(
                    "eof.incomplete_head = delegate: an incomplete head followed by the client's half close is answered (by the route of that request): {}",
                    names(&answered)
                ),
            ));
        }
        (false, false) => {
            // One setting covers every incomplete head: delegate, and the heads the reference
            // closed on get a silent closing route of their own.
            policy.eof.incomplete_head = rsh_http::OnEof::Delegate;
            out.push(report(
                DERIVED,
                format!(
                    "eof.incomplete_head = delegate: an incomplete head followed by the client's half close is answered in {} (by the route of that request) and closed without an answer in {} (by a silent closing route)",
                    names(&answered),
                    names(&closed)
                ),
            ));
        }
    }
}

/// The fields of `new` that differ from `old`, one level deep.
fn changed<T: Serialize>(new: &T, old: &T) -> serde_json::Map<String, serde_json::Value> {
    let (Ok(serde_json::Value::Object(n)), Ok(serde_json::Value::Object(o))) =
        (serde_json::to_value(new), serde_json::to_value(old))
    else {
        return serde_json::Map::new();
    };
    n.into_iter().filter(|(k, v)| o.get(k) != Some(v)).collect()
}

/// Derives the connection policy from every HTTP-over-TCP run of `sources`. `idle_close_us`:
/// a close later than this after the last answer is a timeout rather than a prompt close.
pub fn derive(sources: &[Source], idle_close_us: u64) -> Derived {
    let default = ConnPolicy::default();
    let mut reports = Vec::new();
    let mut policy = default.clone();
    let runs = facts(sources, &default);
    derive_limits(&runs, &mut policy.limits, &mut reports);
    derive_leading_lines(&runs, &mut policy.limits, &mut reports);
    // The grammar is judged on the requests as the engine reads them with those limits.
    let limited = facts(sources, &policy);
    if let Some(r) = derive_rules(&limited, &policy, &mut reports) {
        policy.non_http.request_line_rules = Some(r);
    }
    let ruled = facts(sources, &policy);
    policy.parse.version = derive_version(&ruled, &policy, &mut reports);
    let parsed = facts(sources, &policy);
    derive_timeouts(&parsed, &mut policy, &mut reports);
    derive_linger(&parsed, idle_close_us, &mut policy, &mut reports);
    derive_max_requests(&parsed, &mut policy, &mut reports);
    derive_half_close(&parsed, &mut policy, &mut reports);
    derive_eof(&parsed, &mut policy, &mut reports);
    derive_sniffing(&parsed, &mut policy, &mut reports);
    let mut json = serde_json::Map::new();
    for (k, (new, old)) in [
        (
            "limits",
            (
                serde_json::to_value(&policy.limits),
                serde_json::to_value(&default.limits),
            ),
        ),
        (
            "non_http",
            (
                serde_json::to_value(&policy.non_http),
                serde_json::to_value(&default.non_http),
            ),
        ),
        (
            "parse",
            (
                serde_json::to_value(&policy.parse),
                serde_json::to_value(&default.parse),
            ),
        ),
        (
            "timeouts",
            (
                serde_json::to_value(&policy.timeouts),
                serde_json::to_value(&default.timeouts),
            ),
        ),
        (
            "linger",
            (
                serde_json::to_value(&policy.linger),
                serde_json::to_value(&default.linger),
            ),
        ),
        (
            "half_close",
            (
                serde_json::to_value(&policy.half_close),
                serde_json::to_value(&default.half_close),
            ),
        ),
        (
            "eof",
            (
                serde_json::to_value(&policy.eof),
                serde_json::to_value(&default.eof),
            ),
        ),
    ] {
        if let (Ok(n), Ok(o)) = (new, old) {
            let diff = changed(&n, &o);
            if !diff.is_empty() {
                json.insert(k.to_owned(), serde_json::Value::Object(diff));
            }
        }
    }
    if let Some(n) = policy.max_requests {
        json.insert("max_requests".into(), serde_json::Value::from(n));
    }
    Derived {
        policy,
        json,
        reports,
    }
}

/// Merges `extra` into `base` (objects recursively; other values replaced).
pub fn merge(base: &mut serde_json::Value, extra: serde_json::Map<String, serde_json::Value>) {
    if !base.is_object() {
        *base = serde_json::Value::Object(serde_json::Map::new());
    }
    let Some(obj) = base.as_object_mut() else {
        return;
    };
    for (k, v) in extra {
        match (obj.get_mut(&k), v) {
            (Some(cur @ serde_json::Value::Object(_)), serde_json::Value::Object(m)) => {
                merge(cur, m);
            }
            (_, v) => {
                obj.insert(k, v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junk_says_whether_the_reference_reads_on() {
        // Bytes no request starts with, no answer, no close: read on.
        assert_eq!(
            junk_evidence(b"\x00\x00", true, false, 8_000_000),
            Some(true)
        );
        assert_eq!(
            junk_evidence(b"SSH-2.0-x\r\n", true, false, 8_000_000),
            Some(true)
        );
        // Closed or answered at once, before a line ended: acted on the first bytes.
        assert_eq!(
            junk_evidence(b"\x16\x03\x01", false, true, 900),
            Some(false)
        );
        // Answered after a line had ended, or closed by a timeout: says nothing.
        assert_eq!(junk_evidence(b"\x00\n", false, true, 900), None);
        assert_eq!(junk_evidence(b"\x00", true, true, 20_000_000), None);
        // A request is not junk.
        assert_eq!(
            junk_evidence(b"GET / HTTP/1.1", true, false, 8_000_000),
            None
        );
        assert_eq!(junk_evidence(b"\r\n", true, false, 8_000_000), None);
        assert_eq!(junk_evidence(b"", true, false, 0), None);
    }
}
