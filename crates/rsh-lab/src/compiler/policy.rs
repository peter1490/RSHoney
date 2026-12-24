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

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;
use std::time::Duration;

use rsh_http::{
    ByteClass, ByteSet, ConnPolicy, ContinueWhenBodyArrived, HalfClosePolicy, HeaderTimerStart,
    LingerOnClose, LingerPolicy, MinRate, OnHalfClose, OnTimeout, Parsed, Phase, ReadVerdict,
    RequestLineRules, ResponseContext, ResponseLimits, ResponseParse, SignatureAction, TimeoutRule,
    VersionSyntax, parse_request, parse_response, read_verdict,
};
use serde::Serialize;

use crate::capture::model::{Dir, OutcomeKind, Party};
use crate::capture::view::RunView;
use crate::compiler::plan::{self, expects_continue};
use crate::compiler::request::{ExchangeView, MAX_EXCHANGES, Tail, send_bounds, split_exchanges};
use crate::compiler::{FlowReport, Source};
use crate::corpus::TransportKind;

/// Kind of the reports of derived values.
pub const DERIVED: &str = "connection-policy";
/// Kind of the reports of values the captures do not determine.
pub const NOT_DERIVED: &str = "connection-policy-unknown";

/// Most responses read from one run: above any per-connection request maximum a product is
/// likely to have (nginx's is 1000), so that a probe can reach it.
const MAX_RESPONSES: usize = 16_384;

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
                let label = format!("{}/{}", s.analysis.corpus.set, m.probe);
                out.push(run_facts(label, r, policy));
            }
        }
    }
    out
}

/// What one run of the reference shows, its requests read with `policy`.
fn run_facts<'a>(label: String, r: &'a RunView, policy: &ConnPolicy) -> RunFacts<'a> {
    let (ex, tail) = split_exchanges(&r.tx, &send_bounds(&r.run), policy);
    let server_closed = matches!(r.run.outcome.kind, OutcomeKind::Fin | OutcomeKind::Rst)
        && r.run.outcome.by == Party::Server;
    let resp = responses(&r.rx, &ex, server_closed);
    RunFacts {
        label,
        run: r,
        ex,
        tail,
        resp,
        server_closed,
        fin: r.run.outcome.kind == OutcomeKind::Fin && r.run.outcome.by == Party::Server,
    }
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
        .filter(|(_, f)| {
            // A 408 before the head ended is a timer's answer, not a refusal of its bytes.
            f.tail.as_ref().is_some_and(|t| t.incomplete)
                && f.resp.len() > f.ex.len()
                && f.resp
                    .get(f.ex.len())
                    .is_some_and(|r| r.status != Some(408))
        })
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
    at_line_end: bool,
) -> Vec<String> {
    let mut p = base.clone();
    p.non_http.request_line_rules = Some(grammar(rules, at_line_end));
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
    /// One separator byte only between two tokens.
    SingleSeparator,
    /// Nothing between the version and the line end.
    NoTrailingSeparator,
    /// The target and the version hold no control byte (HTAB included).
    NoCtlInTokens,
    CrRequiresLf,
    /// The request line ends with CRLF: LF alone is refused.
    NoBareLf,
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
            Rule::SingleSeparator => r.repeated_separators = false,
            Rule::NoTrailingSeparator => r.after_version = Some(ByteSet::default()),
            Rule::NoCtlInTokens => {
                let visible = ByteSet::classes(&[ByteClass::Vchar, ByteClass::ObsText]);
                r.target = Some(visible.clone());
                r.version = Some(visible);
            }
            Rule::CrRequiresLf => r.cr_requires_lf = true,
            Rule::NoBareLf => r.bare_lf = false,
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
            Rule::SingleSeparator => "one SP only between two tokens",
            Rule::NoTrailingSeparator => "no separator after the version",
            Rule::NoCtlInTokens => "no control byte in the target or the version",
            Rule::CrRequiresLf => "a CR must be followed by LF",
            Rule::NoBareLf => "the request line ends with CRLF, not LF alone",
            Rule::NoMissingTarget => "a line ending after the method is refused",
            Rule::NoMissingVersion => "a line ending after the target is refused",
            Rule::NoLeadingEmptyLines => "no empty line before the request line",
        }
    }
}

/// The grammar made of `rules`, refusing at the byte or when the line ends.
fn grammar(rules: &[Rule], at_line_end: bool) -> RequestLineRules {
    let mut r = RequestLineRules::default();
    for x in rules {
        x.apply(&mut r);
    }
    r.reject_at_line_end = at_line_end;
    r
}

/// Whether the request line of these bytes had not ended (empty lines before it aside).
fn line_unfinished(mut b: &[u8]) -> bool {
    while let Some(rest) = b.strip_prefix(b"\r\n").or_else(|| b.strip_prefix(b"\n")) {
        b = rest;
    }
    !b.is_empty() && !b.contains(&b'\n')
}

/// Evaluates a request-line grammar: early answers it explains, and requests the reference
/// accepted that it would refuse.
fn eval_rules(
    runs: &[RunFacts<'_>],
    early: &[(usize, usize)],
    base: &ConnPolicy,
    rules: &[Rule],
    at_line_end: bool,
) -> (Vec<usize>, Vec<String>) {
    let mut p = base.clone();
    p.non_http.request_line_rules = Some(grammar(rules, at_line_end));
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

/// The method byte sets, broadest first.
const METHOD_SETS: [Rule; 3] = [Rule::MethodNoCtl, Rule::MethodTchar, Rule::MethodTcharUpper];

/// The components chosen for one moment of refusal, the early answers they explain and the
/// refusals only they tell from accepted requests.
struct Selection {
    chosen: Vec<Rule>,
    explained: Vec<usize>,
    by_refusal: Vec<String>,
}

/// What one trial of a component set shows.
struct Trial {
    explained: Vec<usize>,
    /// The refused requests (`refusals`) it rejects.
    hit: Vec<String>,
}

/// What a component set is tried against.
struct Evidence<'r, 'a> {
    runs: &'r [RunFacts<'a>],
    early: &'r [(usize, usize)],
    base: &'r ConnPolicy,
    at_line_end: bool,
    /// Requests the engine reads as requests but the reference refused (a closing 400).
    refused: Vec<(usize, usize)>,
    /// Requests the reference neither answered nor gave up on: a grammar must not reject
    /// them.
    waiting: Vec<(usize, usize)>,
}

impl Evidence<'_, '_> {
    /// `rules` tried: `None` when they refuse a request the reference accepted, explain fewer
    /// early answers than `explained`, or (with `cuts`: the components already chosen) cut a
    /// request the reference went on waiting for.
    fn trial(&self, rules: &[Rule], explained: usize, cuts: Option<&[Rule]>) -> Option<Trial> {
        let (ex, broken) = eval_rules(self.runs, self.early, self.base, rules, self.at_line_end);
        if !broken.is_empty() || ex.len() < explained {
            return None;
        }
        let rejected = |refused: &[(usize, usize)], rules: &[Rule]| {
            refusals_rejected(self.runs, refused, self.base, rules, self.at_line_end)
        };
        if cuts.is_some_and(|before| {
            rejected(&self.waiting, rules).len() > rejected(&self.waiting, before).len()
        }) {
            return None;
        }
        Some(Trial {
            explained: ex,
            hit: rejected(&self.refused, rules),
        })
    }
}

/// The smallest set of components that explains the early answers without refusing a request
/// the reference accepted (greedy; broader method sets first).
fn select_rules(
    runs: &[RunFacts<'_>],
    early: &[(usize, usize)],
    base: &ConnPolicy,
    at_line_end: bool,
) -> Selection {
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
            let (ex, broken) = eval_rules(runs, early, base, &trial, at_line_end);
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
    // `waiting`: the requests the reference went on waiting for.
    let waiting: Vec<(usize, usize)> = runs
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            f.run.rx.is_empty()
                && !f.run.tx.is_empty()
                && !f.client_ended_first()
                && !(f.server_closed
                    && f.run
                        .run
                        .outcome
                        .t_us
                        .saturating_sub(f.first_tx_us().unwrap_or(0))
                        < AT_ONCE_US)
        })
        .map(|(i, _)| (i, 0))
        .collect();
    let evidence = Evidence {
        runs,
        early,
        base,
        at_line_end,
        refused: refusals(runs),
        waiting,
    };
    let mut by_refusal: Vec<String> = Vec::new();
    for c in [
        Rule::SeparatorSp,
        Rule::NoCtlInTokens,
        Rule::SingleSeparator,
        Rule::NoTrailingSeparator,
        Rule::NoBareLf,
    ] {
        if evidence.refused.is_empty() || chosen.contains(&c) {
            continue;
        }
        let mut trial = chosen.clone();
        trial.push(c);
        // A rule that would cut a request the reference went on waiting for is not its
        // grammar. (Refusing at the byte, the separator byte is judged as before.)
        let cuts = (c != Rule::SeparatorSp).then_some(chosen.as_slice());
        let Some(mut found) = evidence.trial(&trial, explained.len(), cuts) else {
            continue;
        };
        if c == Rule::SeparatorSp {
            // A tab that does not separate is a byte of the token it is in, where the
            // engine's parser would still split the line: no token holds a control byte,
            // unless a captured request says otherwise.
            let bounds = [
                (!trial.iter().any(|x| x.is_method())).then_some(Rule::MethodNoCtl),
                (!trial.contains(&Rule::NoCtlInTokens)).then_some(Rule::NoCtlInTokens),
            ];
            for b in bounds.into_iter().flatten() {
                let mut more = trial.clone();
                more.push(b);
                if let Some(t) = evidence.trial(&more, explained.len(), Some(&trial)) {
                    (trial, found) = (more, t);
                }
            }
        }
        if found.hit.is_empty() {
            continue;
        }
        chosen = trial;
        explained = found.explained;
        by_refusal.extend(found.hit);
    }
    // The method bytes: a set narrower than the one chosen that rejects more of the refused
    // requests, the broadest of equals.
    let narrowest = chosen.iter().filter_map(|c| method_rank(*c)).max();
    let others: Vec<Rule> = chosen.iter().copied().filter(|c| !c.is_method()).collect();
    let mut hits = if evidence.refused.is_empty() {
        usize::MAX
    } else {
        refusals_rejected(runs, &evidence.refused, base, &chosen, at_line_end).len()
    };
    let mut narrower: Option<(Vec<Rule>, Trial)> = None;
    for (rank, &c) in METHOD_SETS.iter().enumerate() {
        if narrowest.is_some_and(|n| rank <= n) || hits == usize::MAX {
            continue;
        }
        let mut trial = others.clone();
        trial.push(c);
        let found = evidence.trial(&trial, explained.len(), Some(&chosen));
        if let Some(found) = found.filter(|t| t.hit.len() > hits) {
            hits = found.hit.len();
            narrower = Some((trial, found));
        }
    }
    if let Some((rules, found)) = narrower {
        chosen = rules;
        explained = found.explained;
        by_refusal.extend(found.hit);
    }
    by_refusal.sort();
    by_refusal.dedup();
    Selection {
        chosen,
        explained,
        by_refusal,
    }
}

/// Where a method set stands in `METHOD_SETS` (a higher rank is narrower).
fn method_rank(r: Rule) -> Option<usize> {
    METHOD_SETS.iter().position(|&m| m == r)
}

/// The components of `chosen` that no captured answer shows: without one, the grammar
/// explains the same early answers and rejects the same refused requests.
fn not_shown(
    runs: &[RunFacts<'_>],
    early: &[(usize, usize)],
    base: &ConnPolicy,
    chosen: &[Rule],
    at_line_end: bool,
) -> Vec<&'static str> {
    let refused = refusals(runs);
    let shows = |rules: &[Rule]| {
        (
            eval_rules(runs, early, base, rules, at_line_end).0.len(),
            refusals_rejected(runs, &refused, base, rules, at_line_end).len(),
        )
    };
    let whole = shows(chosen);
    chosen
        .iter()
        .filter(|&&c| {
            let rest: Vec<Rule> = chosen.iter().copied().filter(|&x| x != c).collect();
            shows(&rest) == whole
        })
        .map(|c| c.text())
        .collect()
}

/// The request-line grammar, and the moment at which it refuses: at the byte only if the
/// reference is seen to have answered a line whose end it had not received, else when the line
/// ends (the grammar then never cuts a line the reference might still be waiting on).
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
    let unfinished = |n: &usize| {
        early.get(*n).is_some_and(|&(i, k)| {
            runs.get(i)
                .is_some_and(|f| !f.client_ended_first() && line_unfinished(f.request_bytes(k)))
        })
    };
    let at_byte = select_rules(runs, &early, base, false);
    let at_line_end = !at_byte.explained.iter().any(unfinished);
    let Selection {
        chosen,
        explained,
        by_refusal,
    } = if at_line_end {
        select_rules(runs, &early, base, true)
    } else {
        at_byte
    };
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
    let implied = not_shown(runs, &early, base, &chosen, at_line_end);
    let implied_note = if implied.is_empty() {
        String::new()
    } else {
        format!(
            "; assumed, no captured answer depends on: {}",
            implied.join("; ")
        )
    };
    let moment = if at_line_end {
        "judged when the request line ends: no refusal was captured before that".to_owned()
    } else {
        let mut at: Vec<String> = explained
            .iter()
            .filter(|n| unfinished(n))
            .map(label)
            .collect();
        at.sort();
        at.dedup();
        format!(
            "judged at the refused byte: the reference answered an unfinished line in {}",
            names(&at)
        )
    };
    out.push(report(
        DERIVED,
        format!(
            "non_http.request_line_rules: {} ({moment}; the reference answers before the head ends: {}{refusal_note}; no request it accepted breaks them{implied_note})",
            chosen.iter().map(|r| r.text()).collect::<Vec<_>>().join("; "),
            names(&by)
        ),
    ));
    Some(grammar(&chosen, at_line_end))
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
    // Without a deciding major first: it is taken only when it explains more.
    for above in [None, Some(1u8), Some(2)] {
        for case in [false, true] {
            for digits in 1..=3u8 {
                for lz in [true, false] {
                    if digits == 1 && !lz {
                        continue;
                    }
                    // The minor number as the major one first; its own rule only when
                    // that explains more.
                    for minor in [None, Some(!lz)] {
                        if digits == 1 && minor.is_some() {
                            continue;
                        }
                        let syn = VersionSyntax {
                            case_insensitive_name: case,
                            max_digits: digits,
                            leading_zeros: lz,
                            minor_leading_zeros: minor,
                            major_decides_above: above,
                            ..VersionSyntax::default()
                        };
                        let d = disagree(syn);
                        if d.len() < best.1.len() {
                            best = (syn, d);
                        }
                    }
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
                "parse.version = case-insensitive name {}, {} digit(s), leading zeros {}{}{} (from {})",
                syn.case_insensitive_name,
                syn.max_digits,
                syn.leading_zeros,
                syn.minor_leading_zeros
                    .map_or_else(String::new, |z| format!(", in the minor number {z}")),
                syn.major_decides_above.map_or_else(String::new, |n| format!(
                    ", a major number above {n} read whatever follows it"
                )),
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

/// Whether the reference answers as soon as the major number of a version has decided it,
/// before the head ends (`parse.version.answer_on_deciding_byte`): from unfinished heads with
/// such a version, answered or waited on. `runs` are read without that setting, so they end
/// in an incomplete tail.
fn derive_version_moment(
    runs: &[RunFacts<'_>],
    policy: &mut ConnPolicy,
    out: &mut Vec<FlowReport>,
) {
    let Some(above) = policy.parse.version.major_decides_above else {
        return;
    };
    let mut at_once = policy.clone();
    at_once.parse.version.answer_on_deciding_byte = true;
    let (mut answered, mut waited) = (Vec::new(), Vec::new());
    for f in runs {
        if f.client_ended_first() || !f.tail.as_ref().is_some_and(|t| t.incomplete) {
            continue;
        }
        let decided = matches!(
            parse_request(f.request_bytes(f.ex.len()), &at_once),
            Parsed::Request { request, .. }
                if request.head.parsed_version.is_some_and(|v| v.major > above)
        );
        if !decided {
            continue;
        }
        match f.resp.get(f.ex.len()) {
            Some(r) if r.status != Some(408) => answered.push(f.label.clone()),
            _ => waited.push(f.label.clone()),
        }
    }
    for v in [&mut answered, &mut waited] {
        v.sort();
        v.dedup();
    }
    let field = "parse.version.answer_on_deciding_byte";
    match (answered.is_empty(), waited.is_empty()) {
        (false, true) => {
            policy.parse.version.answer_on_deciding_byte = true;
            out.push(report(
                DERIVED,
                format!(
                    "{field} = true (the reference answered on the version of a head that had not ended: {})",
                    names(&answered)
                ),
            ));
        }
        (false, false) => out.push(report(
            NOT_DERIVED,
            format!(
                "{field}: a head that had not ended was answered on its version in {} and waited on in {}",
                names(&answered),
                names(&waited)
            ),
        )),
        (true, _) => out.push(report(
            NOT_DERIVED,
            format!("{field}: no unfinished head with a deciding version was answered"),
        )),
    }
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

/// How far a timer may fire from when a model says it does and still be explained by it: the
/// rig's and the network's delays.
const TIMER_SLACK_US: u64 = 300_000;

/// Where and when the reference gave up on a request it had not received whole.
#[derive(Clone, Copy, Debug)]
struct GaveUp {
    /// Answered 408 (Request Timeout, RFC 9110), else closed without a byte.
    answered: bool,
    /// When (µs since the run began): the answer's first byte, or the close.
    at_us: u64,
    /// Bytes of its stream the client had written by then.
    sent: usize,
}

impl RunFacts<'_> {
    /// The client's writes, in time order: when, and which bytes of its stream.
    fn writes(&self) -> impl Iterator<Item = (u64, Range<usize>)> + '_ {
        self.run
            .run
            .events
            .iter()
            .filter(|e| e.dir == Dir::Tx)
            .map(|e| {
                let len = self.run.tx.len();
                let a = usize::try_from(e.off).unwrap_or(usize::MAX).min(len);
                let b = a
                    .saturating_add(usize::try_from(e.len).unwrap_or(usize::MAX))
                    .min(len);
                (e.t_us, a..b)
            })
    }

    /// When the byte at `pos` of the client's stream was written.
    fn written_us(&self, pos: usize) -> Option<u64> {
        self.writes()
            .find(|(_, r)| r.contains(&pos))
            .map(|(t, _)| t)
    }

    /// When the byte at `pos` of the server's stream was read.
    fn read_us(&self, pos: usize) -> Option<u64> {
        let pos = u64::try_from(pos).unwrap_or(u64::MAX);
        self.run
            .run
            .events
            .iter()
            .find(|e| e.dir == Dir::Rx && e.off.saturating_add(e.len) > pos)
            .map(|e| e.t_us)
    }

    /// The reference's giving up on this run: a 408 as its last answer, or a close without
    /// any answer. Not when the client ended first.
    fn gave_up(&self) -> Option<GaveUp> {
        if self.client_ended_first() || self.run.tx.is_empty() {
            return None;
        }
        let last = self.resp.last();
        let answered = self.server_closed && last.is_some_and(|r| r.status == Some(408));
        let at_us = if answered {
            let line = &last?.status_line;
            let pos = self
                .run
                .rx
                .windows(line.len().max(1))
                .rposition(|w| w == line.as_slice())?;
            self.read_us(pos)?
        } else if self.resp.is_empty() && self.fin && self.run.rx.is_empty() {
            self.run.run.outcome.t_us
        } else {
            return None;
        };
        let sent = self
            .writes()
            .filter(|(t, _)| *t <= at_us)
            .map(|(_, r)| r.end)
            .max()
            .unwrap_or(0);
        Some(GaveUp {
            answered,
            at_us,
            sent,
        })
    }

    /// The writes that carried `part` of the client's stream, clipped to it, each with its
    /// time from `start_us`.
    fn arrivals(&self, part: Range<usize>, start_us: u64) -> Vec<(Duration, Vec<u8>)> {
        self.writes()
            .filter_map(|(t, r)| {
                let a = r.start.max(part.start);
                let b = r.end.min(part.end);
                let bytes = self.run.tx.get(a..b).filter(|x| !x.is_empty())?;
                Some((
                    Duration::from_micros(t.saturating_sub(start_us)),
                    bytes.to_vec(),
                ))
            })
            .collect()
    }
}

/// What one connection shows of a head or body timer.
#[derive(Clone, Debug)]
struct Timed {
    label: String,
    /// What was sent of the phase, each write with its time from the start of the phase.
    arrivals: Vec<(Duration, Vec<u8>)>,
    /// Bytes of `arrivals` that complete the head or body (`None`: they never do).
    complete_after: Option<usize>,
    /// The reference gave up this long after the start (`None`: it took the head or body).
    cut: Option<Duration>,
}

impl Timed {
    /// Whether the engine, under this rule, would do what the reference did.
    fn explained(&self, after_ms: u64, rate: Option<&MinRate>, phase: Phase) -> bool {
        let arrivals: Vec<(Duration, &[u8])> = self
            .arrivals
            .iter()
            .map(|(t, b)| (*t, b.as_slice()))
            .collect();
        match (
            read_verdict(after_ms, rate, phase, &arrivals, self.complete_after),
            self.cut,
        ) {
            (ReadVerdict::Complete(_), None) => true,
            (ReadVerdict::TimedOut(at), Some(cut)) => {
                at.as_micros().abs_diff(cut.as_micros()) <= u128::from(TIMER_SLACK_US)
            }
            _ => false,
        }
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// `v` rounded to `digits` significant digits.
fn rounded(v: u64, digits: u32) -> u64 {
    let len = v.checked_ilog10().map_or(1, |l| l.saturating_add(1));
    if len <= digits {
        return v;
    }
    let unit = 10u64.saturating_pow(len - digits);
    v.saturating_add(unit / 2) / unit * unit
}

fn push_new<T: PartialEq>(v: &mut Vec<T>, x: T) {
    if v.len() < 24 && !v.contains(&x) {
        v.push(x);
    }
}

/// The data rate rule found, and the other values of each bound that fit as well.
struct Fit {
    rule: MinRate,
    also: Vec<String>,
}

/// The data rate rule under which every timed connection behaves as the reference did, when
/// a flat timer of `after_ms` does not explain them. Of the rules that do, the one that claims
/// least: no maximum per read before a long one, the smallest wait per read (none first), no
/// limit of the whole phase before a late one, and the roundest rate. Rates and limits are
/// those the connections given up later than the timer suggest.
fn fit_rate(after_ms: u64, phase: Phase, timed: &[Timed]) -> Option<Fit> {
    let slack_ms = TIMER_SLACK_US / 1000;
    let mut rates: Vec<u64> = Vec::new();
    let mut caps: Vec<u64> = Vec::new();
    let mut waits: Vec<u64> = Vec::new();
    // Every half second up to 10 s: a floor the captures only bound from one side is found at
    // the bound, not at whichever give-up happened to suggest a value.
    let floors: Vec<u64> = (0..=20).map(|n| n * 500).collect();
    // The latest give-ups first: they say most, and rule candidates out soonest.
    let mut order: Vec<&Timed> = timed.iter().collect();
    order.sort_by_key(|t| std::cmp::Reverse(t.cut));
    for t in &order {
        let Some(cut) = t.cut.map(millis) else {
            continue;
        };
        let before: Vec<&(Duration, Vec<u8>)> = t
            .arrivals
            .iter()
            .filter(|(at, _)| millis(*at) <= cut)
            .collect();
        for (at, _) in before.iter().rev().take(2) {
            let gap = cut.saturating_sub(millis(*at));
            if gap >= 5_000 {
                push_new(&mut waits, gap.saturating_add(500) / 1000 * 1000);
            }
        }
        if cut <= after_ms.saturating_add(slack_ms) {
            continue;
        }
        push_new(&mut caps, cut.saturating_add(500) / 1000 * 1000);
        let all: usize = before.iter().map(|(_, b)| b.len()).sum();
        let joined: Vec<u8> = before.iter().flat_map(|(_, b)| b.iter().copied()).collect();
        let lines = joined
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i.saturating_add(1));
        for n in [all, lines] {
            let n = u64::try_from(n).unwrap_or(u64::MAX);
            let rate = n.saturating_mul(1000) / (cut - after_ms);
            for digits in [1, 2] {
                let r = rounded(rate, digits);
                if r > 0 {
                    push_new(&mut rates, r);
                }
            }
        }
    }
    let holds: &[bool] = if phase == Phase::Head {
        &[false, true]
    } else {
        &[false]
    };
    // Roundest first.
    rates.sort_by_key(|&r| {
        let mut v = r;
        while v % 10 == 0 && v > 0 {
            v /= 10;
        }
        (v.checked_ilog10().unwrap_or(0), r)
    });
    // The least restrictive first: none, then the longest.
    let weakest_first = |mut v: Vec<u64>| {
        v.sort_by_key(|&x| std::cmp::Reverse(x));
        std::iter::once(None)
            .chain(v.into_iter().map(Some))
            .collect::<Vec<Option<u64>>>()
    };
    let (waits, caps) = (weakest_first(waits), weakest_first(caps));
    let explains = |rule: &MinRate| {
        order
            .iter()
            .all(|t| t.explained(after_ms, Some(rule), phase))
    };
    let found = waits.iter().find_map(|&max_read_wait_ms| {
        floors.iter().find_map(|&min_read_wait_ms| {
            holds.iter().find_map(|&hold_back_unterminated_line| {
                caps.iter().find_map(|&max_ms| {
                    rates.iter().find_map(|&bytes_per_sec| {
                        let rule = MinRate {
                            min_read_wait_ms,
                            max_read_wait_ms,
                            hold_back_unterminated_line,
                            ..MinRate::new(bytes_per_sec, max_ms)
                        };
                        explains(&rule).then_some(rule)
                    })
                })
            })
        })
    })?;
    // What else each bound could be, the others as found.
    let mut also = Vec::new();
    let mut note = |what: &str, values: Vec<String>| {
        if let (Some(a), Some(b)) = (values.first(), values.last()) {
            also.push(if values.len() == 1 {
                format!("{what} {a}")
            } else {
                format!("{what} {a} to {b}")
            });
        }
    };
    let shown = |v: Option<u64>| v.map_or_else(|| "none".to_owned(), |v| format!("{v} ms"));
    note(
        "a wait per read of at least",
        floors
            .iter()
            .filter(|&&v| {
                v != found.min_read_wait_ms
                    && explains(&MinRate {
                        min_read_wait_ms: v,
                        ..found
                    })
            })
            .map(|v| format!("{v} ms"))
            .collect(),
    );
    note(
        "a longest wait per read of",
        waits
            .iter()
            .filter(|&&v| {
                v != found.max_read_wait_ms
                    && explains(&MinRate {
                        max_read_wait_ms: v,
                        ..found
                    })
            })
            .map(|&v| shown(v))
            .collect(),
    );
    note(
        "a limit of the whole phase of",
        caps.iter()
            .filter(|&&v| v != found.max_ms && explains(&MinRate { max_ms: v, ..found }))
            .map(|&v| shown(v))
            .collect(),
    );
    note(
        "a rate of",
        rates
            .iter()
            .filter(|&&v| {
                v != found.bytes_per_sec
                    && explains(&MinRate {
                        bytes_per_sec: v,
                        ..found
                    })
            })
            .map(|v| format!("{v} B/s"))
            .collect(),
    );
    Some(Fit { rule: found, also })
}

/// [`rate_text`] with the values that fit as well.
fn fit_text(fit: &Fit) -> String {
    let mut s = rate_text(&fit.rule);
    if !fit.also.is_empty() {
        s.push_str(&format!(
            " (the captures are also explained by {})",
            fit.also.join(", ")
        ));
    }
    s
}

fn rate_text(r: &MinRate) -> String {
    let mut s = format!("{} B/s extend it", r.bytes_per_sec);
    match r.max_ms {
        Some(max) => s.push_str(&format!(", up to {max} ms")),
        None => s.push_str(", without a shown limit"),
    }
    if r.min_read_wait_ms > 0 {
        s.push_str(&format!(
            "; each read waits at least {} ms",
            r.min_read_wait_ms
        ));
    }
    if let Some(max) = r.max_read_wait_ms {
        s.push_str(&format!("; no read waits longer than {max} ms"));
    }
    if r.hold_back_unterminated_line {
        s.push_str("; an unfinished line counts once more has arrived");
    }
    s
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

/// The head cut of a run: the reference gave up while the first request's head had not ended
/// (whatever the client sent afterwards).
fn head_cut(f: &RunFacts<'_>, policy: &ConnPolicy) -> Option<HeadCut> {
    let gave = f.gave_up()?;
    if f.resp.len() > 1 {
        return None;
    }
    let sent = f.run.tx.get(..gave.sent).filter(|s| !s.is_empty())?;
    if !matches!(parse_request(sent, policy), Parsed::Incomplete) {
        return None;
    }
    let first = f.first_tx_us()?;
    let start = sent
        .iter()
        .take_while(|b| matches!(b, b'\r' | b'\n'))
        .count();
    Some(HeadCut {
        from_first_us: gave.at_us.saturating_sub(first),
        from_accept_us: gave.at_us.saturating_sub(f.connect_us()),
        wait_us: first.saturating_sub(f.connect_us()),
        answered: gave.answered,
        line_ended: sent.get(start..).is_some_and(|b| b.contains(&b'\n')),
    })
}

/// When the reference answered 408 to a first request whose head, ending at `head_end` of
/// the stream, the client had just completed (µs since the run began).
fn late_head_cut(f: &RunFacts<'_>, head_end: usize) -> Option<u64> {
    let gave = f.gave_up().filter(|g| g.answered && f.resp.len() == 1)?;
    let written = f.written_us(head_end.checked_sub(1)?)?;
    (gave.at_us.saturating_sub(written) < AT_ONCE_US).then_some(gave.at_us)
}

/// Every connection that says how long a head may take, counted from `start`.
fn timed_heads(runs: &[RunFacts<'_>], policy: &ConnPolicy, start: HeaderTimerStart) -> Vec<Timed> {
    let mut out = Vec::new();
    for f in runs {
        let began = |first_byte: usize| match start {
            HeaderTimerStart::Accept if first_byte == 0 => Some(f.connect_us()),
            _ => f.written_us(first_byte),
        };
        if let Some(cut) = head_cut(f, policy) {
            let Some(t0) = began(0) else { continue };
            let whole = head_size(&f.run.tx).head;
            let ends = matches!(
                f.run.tx.get(..whole).map(|h| parse_request(h, policy)),
                Some(Parsed::Request { .. })
            );
            let cut_us = match start {
                HeaderTimerStart::Accept => cut.from_accept_us,
                _ => cut.from_first_us,
            };
            out.push(Timed {
                label: f.label.clone(),
                arrivals: f.arrivals(0..f.run.tx.len(), t0),
                complete_after: ends.then_some(whole),
                cut: Some(Duration::from_micros(cut_us)),
            });
            continue;
        }
        for (k, e) in f.ex.iter().enumerate() {
            let Some(status) = f.resp.get(k).map(|r| r.status) else {
                continue;
            };
            if !e.parsed {
                continue;
            }
            let head = head_size(f.request_bytes(k)).head;
            let Some(t0) = began(e.tx.start) else {
                continue;
            };
            // A 408 that came with the end of the head: the head was too late. A later one
            // says the body was.
            let cut = if status == Some(408) {
                match late_head_cut(f, e.tx.start.saturating_add(head)) {
                    Some(at) if k == 0 => Some(Duration::from_micros(at.saturating_sub(t0))),
                    _ => continue,
                }
            } else {
                None
            };
            out.push(Timed {
                label: f.label.clone(),
                arrivals: f.arrivals(e.tx.start..e.tx.start.saturating_add(head), t0),
                complete_after: Some(head),
                cut,
            });
        }
    }
    out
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
    // Runs whose head the reference gave up on: without a byte, or after a 408.
    let closing: Vec<HeadCut> = runs.iter().filter_map(|f| head_cut(f, policy)).collect();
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
    let timed = timed_heads(runs, policy, start);
    // Heads the reference completed and answered must have arrived within the timeout, unless
    // a data rate extends it.
    let mut slow: Vec<String> = Vec::new();
    let mut later: Vec<String> = Vec::new();
    for t in &timed {
        if t.explained(ms, None, Phase::Head) {
            continue;
        }
        let into = if t.cut.is_none() {
            &mut slow
        } else {
            &mut later
        };
        if !into.contains(&t.label) {
            into.push(t.label.clone());
        }
    }
    let mut rate = None;
    if !slow.is_empty() || !later.is_empty() {
        rate = fit_rate(ms, Phase::Head, &timed);
        if rate.is_none() {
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
            out.push(report(
                NOT_DERIVED,
                format!(
                    "timeouts.header_min_rate: {} were given up later than {ms} ms, and no data rate rule explains every connection",
                    names(&later)
                ),
            ));
        }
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
    if rate.is_none()
        && let (Some(a), Some(b)) = (shortest(true), shortest(false))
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
    if let Some(fit) = rate {
        policy.timeouts.header_min_rate = Some(fit.rule);
        out.push(report(
            DERIVED,
            format!(
                "timeouts.header_min_rate: {} (explains {} timed head(s))",
                fit_text(&fit),
                timed.len()
            ),
        ));
    }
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

/// The body timeout, from requests whose body never (or too slowly) arrived.
fn derive_body_timeout(runs: &[RunFacts<'_>], policy: &mut ConnPolicy, out: &mut Vec<FlowReport>) {
    let mut timed: Vec<Timed> = Vec::new();
    // Of the connections given up on: how long after the head ended, and whether with a 408.
    let mut cuts: Vec<(u64, bool, String)> = Vec::new();
    for f in runs {
        if let Some(gave) = f.gave_up() {
            let sent = f.run.tx.get(..gave.sent).unwrap_or(&[]);
            let (ex, tail) = split_exchanges(sent, &[], policy);
            let Some(cut) = ex.last().filter(|e| {
                tail.is_none()
                    && e.parsed
                    && !e.body_complete
                    && f.resp.len() <= ex.len()
                    && f.resp.len() + 1 >= ex.len()
            }) else {
                continue;
            };
            let k = cut.index;
            // A 408 answers this request; a silent close leaves it without an answer.
            if (gave.answered && f.resp.len() != k + 1) || (!gave.answered && k != 0) {
                continue;
            }
            let head = head_size(f.run.tx.get(cut.tx.start..).unwrap_or(&[])).head;
            let body = cut.tx.start.saturating_add(head);
            let Some(t0) = body.checked_sub(1).and_then(|p| f.written_us(p)) else {
                continue;
            };
            let after = gave.at_us.saturating_sub(t0);
            // Given up at once: a refusal, not a timer.
            if after < AT_ONCE_US {
                continue;
            }
            let complete_after =
                f.ex.get(k)
                    .filter(|e| e.body_complete)
                    .map(|e| e.tx.end.saturating_sub(body));
            timed.push(Timed {
                label: f.label.clone(),
                arrivals: f.arrivals(body..f.run.tx.len(), t0),
                complete_after,
                cut: Some(Duration::from_micros(after)),
            });
            cuts.push((after / 1000, gave.answered, f.label.clone()));
            continue;
        }
        // Bodies the reference waited for and took.
        for (k, e) in f.ex.iter().enumerate() {
            let Some(r) = f.resp.get(k) else { continue };
            if !e.parsed || !e.body_complete || r.status == Some(408) {
                continue;
            }
            let head = head_size(f.request_bytes(k)).head;
            let body = e.tx.start.saturating_add(head);
            if body >= e.tx.end {
                continue;
            }
            let Some(t0) = body.checked_sub(1).and_then(|p| f.written_us(p)) else {
                continue;
            };
            // Answered before the body had been sent: it was not waited for.
            let answered = f
                .run
                .run
                .events
                .iter()
                .filter(|x| x.dir == Dir::Rx && x.t_us >= t0)
                .map(|x| x.t_us)
                .min();
            let sent = f.written_us(e.tx.end - 1);
            if !answered.zip(sent).is_some_and(|(a, s)| a >= s) {
                continue;
            }
            timed.push(Timed {
                label: f.label.clone(),
                arrivals: f.arrivals(body..e.tx.end, t0),
                complete_after: Some(e.tx.end - body),
                cut: None,
            });
        }
    }
    let Some(ms) = cuts.iter().map(|c| c.0).min() else {
        out.push(report(
            NOT_DERIVED,
            "timeouts.body: the reference gave up on no unfinished body".into(),
        ));
        return;
    };
    let answered = cuts.iter().filter(|c| c.1).count();
    if answered > 0 && answered < cuts.len() {
        out.push(report(
            NOT_DERIVED,
            "timeouts.body: some unfinished bodies were answered 408 and others closed silently"
                .into(),
        ));
        return;
    }
    let unexplained: Vec<String> = timed
        .iter()
        .filter(|t| !t.explained(ms, None, Phase::Body))
        .map(|t| t.label.clone())
        .collect();
    let mut rate = None;
    if !unexplained.is_empty() {
        rate = fit_rate(ms, Phase::Body, &timed);
        if rate.is_none() {
            out.push(report(
                NOT_DERIVED,
                format!(
                    "timeouts.body: {} did not behave as after a flat {ms} ms, and no data rate rule explains every connection",
                    names(&unexplained)
                ),
            ));
            if timed
                .iter()
                .any(|t| t.cut.is_none() && !t.explained(ms, None, Phase::Body))
            {
                return;
            }
        }
    }
    let on_fire = if answered > 0 {
        OnTimeout::Delegate
    } else {
        OnTimeout::Close
    };
    policy.timeouts.body = Some(TimeoutRule {
        after_ms: ms,
        on_fire,
    });
    if let Some(fit) = rate {
        policy.timeouts.body_min_rate = Some(fit.rule);
        out.push(report(
            DERIVED,
            format!(
                "timeouts.body_min_rate: {} (explains {} timed bodies)",
                fit_text(&fit),
                timed.len()
            ),
        ));
    }
    let labels: Vec<String> = cuts.iter().map(|c| c.2.clone()).collect();
    out.push(report(
        DERIVED,
        format!(
            "timeouts.body = {ms} ms after the head, {} (shortest of {} unfinished bodies: {})",
            if answered > 0 {
                "answered by the route of the timeout anomaly (408)"
            } else {
                "close without an answer"
            },
            cuts.len(),
            names(&labels)
        ),
    ));
}

/// A delegated body timeout is answered by a route of the bundle. Where the compiler has no
/// form for that answer, delegating would let the route of the completed request answer, which
/// the reference never did: the engine then closes when the timer fires instead.
fn keep_body_timeout_answerable(
    sources: &[Source],
    runs: &[RunFacts<'_>],
    idle_close_us: u64,
    policy: &mut ConnPolicy,
    out: &mut Vec<FlowReport>,
) {
    let delegated = policy
        .timeouts
        .body
        .as_ref()
        .is_some_and(|r| r.on_fire == OnTimeout::Delegate);
    // A connection whose unfinished body the reference answered.
    let Some(label) = runs
        .iter()
        .find(|f| {
            delegated
                && f.gave_up().is_some_and(|g| g.answered)
                && f.ex.first().is_some_and(|e| e.parsed)
                && head_cut(f, policy).is_none()
        })
        .map(|f| &f.label)
    else {
        return;
    };
    let refused = sources.iter().enumerate().any(|(i, s)| {
        s.analysis
            .probes
            .iter()
            .filter(|m| format!("{}/{}", s.analysis.corpus.set, m.probe) == *label)
            .any(|m| {
                plan::prepare(i, &s.analysis, &s.captures, m, idle_close_us, policy)
                    .err()
                    .is_some_and(|errors| {
                        errors
                            .iter()
                            .any(|e| e.message.contains("timer of its own"))
                    })
            })
    });
    if refused && let Some(rule) = policy.timeouts.body.as_mut() {
        rule.on_fire = OnTimeout::Close;
        out.push(report(
            NOT_DERIVED,
            format!(
                "timeouts.body: the reference answers when the body timer fires ({label}), which has no compiled form; the connection is closed then instead"
            ),
        ));
    }
}

/// The bytes of request `e`'s body, as sent.
fn body_len(run: &RunView, e: &ExchangeView) -> usize {
    let head = head_size(run.tx.get(e.tx.clone()).unwrap_or(&[])).head;
    e.tx.len().saturating_sub(head)
}

/// How many bytes of request `e`'s body the client wrote in the burst that ended its head.
pub(crate) fn body_with_head(run: &RunView, e: &ExchangeView) -> usize {
    let head = head_size(run.tx.get(e.tx.clone()).unwrap_or(&[])).head;
    let body = e.tx.start.saturating_add(head);
    let burst = send_bounds(&run.run)
        .into_iter()
        .find(|&b| b >= body)
        .unwrap_or(run.tx.len());
    burst.min(e.tx.end).saturating_sub(body)
}

/// Whether `100 Continue` is left out when the body came with the head, from requests with
/// the expectation whose body did and did not.
fn derive_continue(runs: &[RunFacts<'_>], policy: &mut ConnPolicy, out: &mut Vec<FlowReport>) {
    #[derive(Default)]
    struct Seen {
        /// A body sent after the head got `100 Continue`.
        later_got: bool,
        /// Runs whose whole body, or part of it, came with the head: (got 100, label).
        whole: Vec<(bool, String)>,
        part: Vec<(bool, String)>,
    }
    let mut by_target: BTreeMap<(Vec<u8>, Vec<u8>), Seen> = BTreeMap::new();
    for f in runs {
        let Some(e) = f.ex.first() else { continue };
        if !e.parsed
            || !expects_continue(&e.view)
            || e.view.version.as_ref() != b"HTTP/1.1"
            || !declares_body(&e.view.headers)
        {
            continue;
        }
        let with_head = body_with_head(f.run, e);
        let got = f.run.rx.starts_with(b"HTTP/1.1 100");
        let seen = by_target
            .entry((e.view.method.to_vec(), e.view.target.to_vec()))
            .or_default();
        if with_head == 0 {
            seen.later_got |= got;
        } else if e.body_complete && with_head >= body_len(f.run, e) {
            seen.whole.push((got, f.label.clone()));
        } else {
            seen.part.push((got, f.label.clone()));
        }
    }
    // A server that answers on the head (no interim for anyone) says nothing.
    let all = |whole: bool| -> Vec<(bool, String)> {
        by_target
            .values()
            .filter(|s| s.later_got)
            .flat_map(|s| if whole { &s.whole } else { &s.part }.iter().cloned())
            .collect()
    };
    let (whole, part) = (all(true), all(false));
    let sent_anyway: Vec<String> = by_target
        .values()
        .flat_map(|s| s.whole.iter().chain(&s.part))
        .filter(|(got, _)| *got)
        .map(|(_, l)| l.clone())
        .collect();
    let skipped = |v: &[(bool, String)]| !v.is_empty() && v.iter().all(|(got, _)| !got);
    let chosen = if skipped(&part) && !whole.iter().any(|(got, _)| *got) {
        ContinueWhenBodyArrived::SkipIfAny
    } else if skipped(&whole) {
        ContinueWhenBodyArrived::SkipIfComplete
    } else {
        ContinueWhenBodyArrived::Send
    };
    if chosen.is_send() {
        if !sent_anyway.is_empty() {
            out.push(report(
                DERIVED,
                format!(
                    "continue_when_body_arrived = send (the default): 100 Continue came although body bytes had come with the head ({})",
                    names(&sent_anyway)
                ),
            ));
        }
        return;
    }
    policy.continue_when_body_arrived = chosen;
    let labels: Vec<String> = whole.iter().chain(&part).map(|(_, l)| l.clone()).collect();
    out.push(report(
        DERIVED,
        format!(
            "continue_when_body_arrived = {}: no 100 Continue when the body came with the head, one when it came after ({})",
            if chosen == ContinueWhenBodyArrived::SkipIfAny {
                "skip_if_any"
            } else {
                "skip_if_complete"
            },
            names(&labels)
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

/// Every request a run sent, past the [`MAX_EXCHANGES`] the run's facts hold: a probe that
/// reaches a per-connection maximum may send more.
fn all_requests<'f>(f: &'f RunFacts<'_>, policy: &ConnPolicy) -> Cow<'f, [ExchangeView]> {
    if f.ex.len() < MAX_EXCHANGES || f.tail.is_none() {
        return Cow::Borrowed(&f.ex);
    }
    let mut all = f.ex.clone();
    let mut at = all.last().map_or(0, |e| e.tx.end);
    while all.len() < MAX_RESPONSES {
        let rest = f.run.tx.get(at..).unwrap_or(&[]);
        let (more, _) = split_exchanges(rest, &[], policy);
        let Some(end) = more.last().map(|e| e.tx.end) else {
            break;
        };
        all.extend(more);
        at = at.saturating_add(end);
    }
    Cow::Owned(all)
}

/// The most exchanges per connection: runs whose complete requests the reference answered only
/// in part, closing after an ordinary answer.
fn derive_max_requests(runs: &[RunFacts<'_>], policy: &mut ConnPolicy, out: &mut Vec<FlowReport>) {
    let mut cut: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut most = 0usize;
    for f in runs {
        most = most.max(f.resp.len());
        let n = f.resp.len();
        if n == 0 || !f.fin {
            continue;
        }
        let ex = all_requests(f, policy);
        // Unread bytes after the last request the facts hold are more requests.
        let whole = f.tail.is_none() || ex.len() > f.ex.len();
        if !whole || ex.len() <= n || !ex.iter().all(|e| e.parsed && e.body_complete) {
            continue;
        }
        let ordinary = f
            .resp
            .get(n - 1)
            .and_then(|r| r.status)
            .is_some_and(|s| s < 400);
        if ordinary && ex.get(n - 1).is_some_and(|e| !asks_close(e)) {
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
    let versioned = facts(sources, &policy);
    derive_version_moment(&versioned, &mut policy, &mut reports);
    let parsed = facts(sources, &policy);
    derive_timeouts(&parsed, &mut policy, &mut reports);
    derive_body_timeout(&parsed, &mut policy, &mut reports);
    keep_body_timeout_answerable(sources, &parsed, idle_close_us, &mut policy, &mut reports);
    derive_continue(&parsed, &mut policy, &mut reports);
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
    if !policy.continue_when_body_arrived.is_send()
        && let Ok(v) = serde_json::to_value(policy.continue_when_body_arrived)
    {
        json.insert("continue_when_body_arrived".into(), v);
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

    // The runs below are made up (illustrative, UNVERIFIED — not captured from a reference
    // system); they exercise the derivations.

    /// A run from what each side sent and when (µs from the accept), and when and how the
    /// server ended it (`None`: the client did, last).
    fn view(events: &[(u64, Dir, &[u8])], server_fin_us: Option<u64>) -> RunView {
        let (mut tx, mut rx) = (Vec::new(), Vec::new());
        let (mut chunks, mut steps) = (Vec::new(), Vec::new());
        let mut last = 0;
        for &(t, dir, bytes) in events {
            let side = if dir == Dir::Tx { &mut tx } else { &mut rx };
            let off = side.len();
            side.extend_from_slice(bytes);
            chunks.push(serde_json::json!({
                "t_us": t, "dir": dir, "off": off, "len": bytes.len()
            }));
            // A recv step before each send keeps the sends apart.
            steps.push(serde_json::json!({
                "index": steps.len(), "kind": "recv", "t_start_us": t, "t_end_us": t
            }));
            if dir == Dir::Tx {
                steps.push(serde_json::json!({
                    "index": steps.len(), "kind": "send", "t_start_us": t, "t_end_us": t,
                    "tx": [off, off + bytes.len()]
                }));
            }
            last = t;
        }
        let outcome = match server_fin_us {
            Some(t) => serde_json::json!({"kind": "fin", "by": "server", "t_us": t}),
            None => serde_json::json!({"kind": "timeout", "by": "none", "t_us": last}),
        };
        let run = serde_json::from_value(serde_json::json!({
            "v": 1, "run": "c/0", "seq": 0, "set": "s", "probe": "p", "rep": 0,
            "transport": "tcp",
            "target": {"service": "http", "host": "h", "port": 80, "vhost": "h"},
            "started_at": "2026-01-01T00:00:00Z", "started_unix_ms": 0,
            "steps": steps,
            "tx": {"sha256": "", "len": tx.len()}, "rx": {"sha256": "", "len": rx.len()},
            "events": chunks, "expansions": [], "outcome": outcome,
            "timing": {"connect_us": 0, "total_us": last}
        }))
        .expect("a run");
        RunView {
            capture: 0,
            run,
            tx,
            rx,
        }
    }

    const TIMEOUT: &[u8] =
        b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

    fn facts_of<'a>(runs: &'a [RunView], policy: &ConnPolicy) -> Vec<RunFacts<'a>> {
        runs.iter()
            .enumerate()
            .map(|(i, r)| run_facts(format!("s/{i}"), r, policy))
            .collect()
    }

    /// The head or body runs a server with this rule would produce: `sends` are (ms, bytes)
    /// of the phase's bytes, `before` what preceded them at 0 (the head of a body run).
    fn served(
        after_ms: u64,
        rule: Option<&MinRate>,
        phase: Phase,
        before: &[u8],
        sends: &[(u64, Vec<u8>)],
        complete_after: Option<usize>,
    ) -> RunView {
        let arrivals: Vec<(Duration, &[u8])> = sends
            .iter()
            .map(|(t, b)| (Duration::from_millis(*t), b.as_slice()))
            .collect();
        let verdict = read_verdict(after_ms, rule, phase, &arrivals, complete_after);
        let (at, answer) = match verdict {
            ReadVerdict::TimedOut(at) => (at, TIMEOUT),
            ReadVerdict::Complete(at) => (at, OK),
        };
        // The clock of the phase starts at 1 ms.
        let at_us = 1_000 + u64::try_from(at.as_micros()).expect("small");
        let mut events: Vec<(u64, Dir, &[u8])> = Vec::new();
        if !before.is_empty() {
            events.push((1_000, Dir::Tx, before));
        }
        let mut sent_answer = false;
        for (t, b) in sends {
            let t = 1_000 + t * 1_000;
            if !sent_answer && t > at_us {
                events.push((at_us, Dir::Rx, answer));
                sent_answer = true;
            }
            events.push((t, Dir::Tx, b));
        }
        if !sent_answer {
            events.push((at_us, Dir::Rx, answer));
        }
        view(&events, Some(at_us.max(events.last().map_or(0, |e| e.0))))
    }

    fn rule() -> MinRate {
        MinRate {
            min_read_wait_ms: 1_000,
            hold_back_unterminated_line: true,
            ..MinRate::new(500, Some(40_000))
        }
    }

    #[test]
    fn a_header_rate_is_recovered_from_heads_given_up_later() {
        let head = b"GET / HTTP/1.1\r\nHost: h\r\n".to_vec();
        let lines = |n: usize, len: usize| {
            format!("X-A: {}\r\n", "a".repeat(len - 7))
                .repeat(n)
                .into_bytes()
        };
        let mut cases: Vec<Vec<(u64, Vec<u8>)>> = vec![
            vec![(0, head.clone())],
            vec![(0, head.clone()), (1_000, lines(1, 5_000))],
            vec![(0, head.clone()), (1_000, lines(8, 5_000))],
            vec![(0, b"GET / HT".to_vec())],
            vec![
                (0, head.clone()),
                (19_900, b"X".to_vec()),
                (20_400, b"-A: 1\r\n\r\n".to_vec()),
            ],
            vec![(0, head.clone()), (25_000, b"\r\n".to_vec())],
            // Says whether an unfinished line counts.
            vec![(0, [&head[..], b"X-Long: ", &[b'a'; 5_000]].concat())],
        ];
        cases.push(
            std::iter::once((0, head.clone()))
                .chain((1..30).map(|s| (s * 1_000, b"X".to_vec())))
                .collect(),
        );
        let runs: Vec<RunView> = cases
            .iter()
            .map(|sends| {
                let whole: Vec<u8> = sends.iter().flat_map(|(_, b)| b.clone()).collect();
                let ends = whole
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|i| i + 4);
                let mut run = served(20_000, Some(&rule()), Phase::Head, b"", sends, ends);
                // A request line that never ended is closed without an answer.
                if !run.tx.contains(&b'\n') {
                    run.rx.clear();
                    run.run.events.retain(|e| e.dir == Dir::Tx);
                }
                run
            })
            .collect();
        let policy = ConnPolicy::default();
        let facts = facts_of(&runs, &policy);
        let (mut got, mut out) = (ConnPolicy::default(), Vec::new());
        derive_timeouts(&facts, &mut got, &mut out);
        assert_eq!(
            got.timeouts.header,
            Some(TimeoutRule {
                after_ms: 20_000,
                on_fire: OnTimeout::Delegate
            }),
            "{out:?}"
        );
        assert_eq!(
            got.timeouts.header_before_request_line,
            Some(OnTimeout::Close)
        );
        assert_eq!(got.timeouts.header_min_rate, Some(rule()), "{out:?}");
    }

    #[test]
    fn a_head_given_up_before_the_client_finished_it_is_a_timeout() {
        // No rate: the flat timer explains everything, the late end of the head included.
        let head = b"GET / HTTP/1.1\r\nHost: h\r\n".to_vec();
        let sends = vec![(0, head), (25_000, b"\r\n".to_vec())];
        let n = sends.iter().map(|(_, b)| b.len()).sum();
        let runs = [served(20_000, None, Phase::Head, b"", &sends, Some(n))];
        let policy = ConnPolicy::default();
        let (mut got, mut out) = (ConnPolicy::default(), Vec::new());
        derive_timeouts(&facts_of(&runs, &policy), &mut got, &mut out);
        assert_eq!(
            got.timeouts.header,
            Some(TimeoutRule {
                after_ms: 20_000,
                on_fire: OnTimeout::Delegate
            }),
            "{out:?}"
        );
        assert_eq!(got.timeouts.header_min_rate, None);
    }

    #[test]
    fn a_body_timer_and_its_rate_are_derived() {
        let head: &[u8] = b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 100000\r\n\r\n";
        let rate = MinRate {
            min_read_wait_ms: 1_000,
            max_read_wait_ms: Some(60_000),
            ..MinRate::new(500, None)
        };
        let body = |sends: &[(u64, usize)]| {
            let sends: Vec<(u64, Vec<u8>)> =
                sends.iter().map(|&(t, n)| (t, vec![b'a'; n])).collect();
            served(20_000, Some(&rate), Phase::Body, head, &sends, None)
        };
        let runs = [
            body(&[(0, 1)]),
            body(&[(0, 5_000)]),
            body(&[(1_000, 750)]),
            body(&[(1_000, 50_000)]),
            body(&[(19_900, 2_000)]),
            // Tells a per-read wait from a limit of the whole body.
            body(&[(1_000, 25_000), (30_000, 25_000)]),
        ];
        let policy = ConnPolicy::default();
        let (mut got, mut out) = (ConnPolicy::default(), Vec::new());
        derive_body_timeout(&facts_of(&runs, &policy), &mut got, &mut out);
        assert_eq!(
            got.timeouts.body,
            Some(TimeoutRule {
                after_ms: 20_002,
                on_fire: OnTimeout::Delegate
            }),
            "{out:?}"
        );
        let found = got.timeouts.body_min_rate.expect("a rate");
        assert_eq!(
            (found.bytes_per_sec, found.max_ms, found.max_read_wait_ms),
            (500, None, Some(60_000)),
            "{out:?}"
        );
    }

    #[test]
    fn a_reference_that_keeps_quiet_about_bodies_gives_no_body_timer() {
        let runs = [view(
            &[
                (1_000, Dir::Tx, b"GET / HTTP/1.1\r\n\r\n"),
                (2_000, Dir::Rx, OK),
            ],
            None,
        )];
        let policy = ConnPolicy::default();
        let (mut got, mut out) = (ConnPolicy::default(), Vec::new());
        derive_body_timeout(&facts_of(&runs, &policy), &mut got, &mut out);
        assert_eq!(got.timeouts, ConnPolicy::default().timeouts);
        assert!(out.iter().all(|r| r.kind == NOT_DERIVED), "{out:?}");
    }

    #[test]
    fn continue_is_skipped_only_on_evidence() {
        let head: &[u8] =
            b"POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n";
        let whole = [head, &b"abcd"[..]].concat();
        let part = [head, &b"ab"[..]].concat();
        let go: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
        let later = view(
            &[
                (1_000, Dir::Tx, head),
                (2_000, Dir::Rx, go),
                (9_000, Dir::Tx, b"abcd"),
                (9_500, Dir::Rx, OK),
            ],
            None,
        );
        let together = |answers: &[&[u8]]| {
            let mut events: Vec<(u64, Dir, &[u8])> = vec![(1_000, Dir::Tx, &whole)];
            events.extend(
                answers
                    .iter()
                    .enumerate()
                    .map(|(i, a)| (2_000 + i as u64, Dir::Rx, *a)),
            );
            view(&events, None)
        };
        let partial = |answers: &[&[u8]]| {
            let mut events: Vec<(u64, Dir, &[u8])> = vec![(1_000, Dir::Tx, &part)];
            events.extend(
                answers
                    .iter()
                    .enumerate()
                    .map(|(i, a)| (2_000 + i as u64, Dir::Rx, *a)),
            );
            events.push((9_000, Dir::Tx, b"cd"));
            view(&events, None)
        };
        let derived = |runs: &[RunView]| {
            let policy = ConnPolicy::default();
            let (mut got, mut out) = (ConnPolicy::default(), Vec::new());
            derive_continue(&facts_of(runs, &policy), &mut got, &mut out);
            got.continue_when_body_arrived
        };
        use ContinueWhenBodyArrived::{Send, SkipIfAny, SkipIfComplete};
        assert_eq!(derived(&[later.clone(), together(&[go, OK])]), Send);
        assert_eq!(derived(&[later.clone(), together(&[OK])]), SkipIfComplete);
        assert_eq!(
            derived(&[later.clone(), together(&[OK]), partial(&[go])]),
            SkipIfComplete
        );
        assert_eq!(
            derived(&[later.clone(), together(&[OK]), partial(&[])]),
            SkipIfAny
        );
        // Without a delayed body that got one, its absence says nothing.
        assert_eq!(derived(&[together(&[OK])]), Send);
    }

    #[test]
    fn a_maximum_beyond_the_exchanges_held_is_found() {
        let get = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".repeat(MAX_EXCHANGES + 40);
        let n = MAX_EXCHANGES + 20;
        let answers = OK.repeat(n);
        let runs = [view(
            &[(1_000, Dir::Tx, &get), (2_000, Dir::Rx, &answers)],
            Some(3_000),
        )];
        let policy = ConnPolicy::default();
        let (mut got, mut out) = (ConnPolicy::default(), Vec::new());
        derive_max_requests(&facts_of(&runs, &policy), &mut got, &mut out);
        assert_eq!(got.max_requests, Some(n as u64), "{out:?}");
    }

    #[test]
    fn a_grammar_rule_does_not_cut_a_request_the_reference_waited_for() {
        let refused: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        let spaces = view(
            &[
                (1_000, Dir::Tx, b"GET  / HTTP/1.1\r\nHost: h\r\n\r\n"),
                (2_000, Dir::Rx, refused),
            ],
            Some(3_000),
        );
        // Two spaces and no line end: the reference goes on waiting.
        let part = view(&[(1_000, Dir::Tx, b"GET  /")], None);
        let derived = |runs: &[RunView]| {
            let policy = ConnPolicy::default();
            let mut out = Vec::new();
            derive_rules(&facts_of(runs, &policy), &policy, &mut out).expect("rules")
        };
        let reads = |rules: &RequestLineRules, bytes: &[u8]| {
            let mut p = ConnPolicy::default();
            p.non_http.request_line_rules = Some(rules.clone());
            parse_request(bytes, &p)
        };
        // No refusal was seen before a line had ended: the grammar is one that judges there,
        // so it cannot cut the line the reference waited for.
        for runs in [vec![spaces.clone()], vec![spaces.clone(), part.clone()]] {
            let rules = derived(&runs);
            assert!(!rules.repeated_separators && rules.reject_at_line_end);
            assert_eq!(reads(&rules, b"GET  /"), Parsed::Incomplete);
            assert!(matches!(
                reads(&rules, b"GET  / HTTP/1.1\r\n"),
                Parsed::Unparseable(_)
            ));
        }
        // A reference seen to answer an unfinished line judges at the byte, and then a rule
        // that would cut the waiting line is not its grammar.
        let early = view(
            &[(1_000, Dir::Tx, b"G\x01"), (2_000, Dir::Rx, refused)],
            Some(3_000),
        );
        let rules = derived(&[early, spaces, part]);
        assert!(rules.method.is_some() && !rules.reject_at_line_end);
        assert!(rules.repeated_separators);
        assert_eq!(reads(&rules, b"GET  /"), Parsed::Incomplete);
    }

    /// The grammar derived from requests the reference answered 200 (`accepted`) and 400
    /// with a close (`refused`), and what the engine makes of a line under it.
    fn grammar_of(accepted: &[&[u8]], refused: &[&[u8]]) -> (RequestLineRules, String) {
        let no: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        let case = |line: &[u8], answer: &'static [u8], closed: Option<u64>| {
            let sent = [line, b"\r\nHost: h\r\n\r\n"].concat();
            view(&[(1_000, Dir::Tx, &sent), (2_000, Dir::Rx, answer)], closed)
        };
        let runs: Vec<RunView> = accepted
            .iter()
            .map(|l| case(l, OK, None))
            .chain(refused.iter().map(|l| case(l, no, Some(3_000))))
            .collect();
        let policy = ConnPolicy::default();
        let mut out = Vec::new();
        let rules = derive_rules(&facts_of(&runs, &policy), &policy, &mut out).expect("rules");
        let report = out.iter().map(|r| r.detail.clone()).collect::<Vec<_>>();
        (rules, report.join("\n"))
    }

    fn refuses(rules: &RequestLineRules, line: &[u8]) -> bool {
        let mut p = ConnPolicy::default();
        p.non_http.request_line_rules = Some(rules.clone());
        let sent = [line, b"\r\nHost: h\r\n\r\n"].concat();
        match parse_request(&sent, &p) {
            Parsed::Unparseable(_) => true,
            Parsed::Request { .. } => false,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_tab_that_does_not_separate_is_not_read_as_a_separator_anywhere() {
        // Refused: tabs between all tokens. Not captured: a tab after the method alone.
        let (rules, report) = grammar_of(
            &[b"GET / HTTP/1.1"],
            &[b"GET\t/\tHTTP/1.1", b"GET  /  HTTP/1.1"],
        );
        for line in [
            &b"GET\t/ HTTP/1.1"[..],
            b"GET\t\t/ HTTP/1.1",
            b"GET\t / HTTP/1.1",
            b"GET \t/ HTTP/1.1",
            b"GET /\tHTTP/1.1",
            b"POST\t/ HTTP/1.1",
            b"G\x01T / HTTP/1.1",
        ] {
            assert!(refuses(&rules, line), "{line:?} {rules:?}");
        }
        assert!(!refuses(&rules, b"GET / HTTP/1.1"));
        assert!(report.contains("method bytes"), "{report}");
    }

    #[test]
    fn a_tab_after_the_method_alone_shows_that_only_sp_separates() {
        let (rules, _) = grammar_of(&[b"GET / HTTP/1.1"], &[b"GET\t/ HTTP/1.1"]);
        assert_eq!(rules.separator, Some(ByteSet::of(&b" "[..])), "{rules:?}");
        assert!(refuses(&rules, b"GET\t/ HTTP/1.1"));
        assert!(refuses(&rules, b"GET\t/robots.txt HTTP/1.1"));
        // A reference seen to read a tab between tokens keeps both separators.
        let (rules, _) = grammar_of(
            &[b"GET / HTTP/1.1", b"GET\t/ HTTP/1.1"],
            &[b"GET  / HTTP/1.1"],
        );
        assert_eq!(rules.separator, None, "{rules:?}");
        assert_eq!(rules.method, None, "{rules:?}");
    }

    #[test]
    fn method_bytes_are_learnt_from_refusals_of_whole_heads() {
        // A slash and a NUL are refused, a lower-case method is read: `tchar`.
        let (rules, report) = grammar_of(
            &[b"GET / HTTP/1.1", b"get / HTTP/1.1"],
            &[b"GE/T / HTTP/1.1", b"G\x00ET / HTTP/1.1"],
        );
        assert_eq!(
            rules.method,
            Some(ByteSet::classes(&[ByteClass::Tchar])),
            "{report}"
        );
        assert!(rules.reject_at_line_end);
        assert!(refuses(&rules, b"G@T / HTTP/1.1"));
        assert!(!refuses(&rules, b"get / HTTP/1.1"));
        assert!(!refuses(&rules, b"G.T / HTTP/1.1"));
        // A NUL alone says no more than that a control is not a method byte.
        let (rules, _) = grammar_of(&[b"GET / HTTP/1.1"], &[b"G\x00ET / HTTP/1.1"]);
        assert_eq!(
            rules.method,
            Some(ByteSet::classes(&[ByteClass::Vchar, ByteClass::ObsText])),
        );
    }

    #[test]
    fn a_line_ended_by_lf_alone_is_refused_when_one_was() {
        let no: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        let runs = [
            view(
                &[
                    (1_000, Dir::Tx, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"),
                    (2_000, Dir::Rx, OK),
                ],
                None,
            ),
            view(
                &[
                    (1_000, Dir::Tx, b"GET / HTTP/1.1\nHost: h\n\n"),
                    (2_000, Dir::Rx, no),
                ],
                Some(3_000),
            ),
        ];
        let policy = ConnPolicy::default();
        let mut out = Vec::new();
        let rules = derive_rules(&facts_of(&runs, &policy), &policy, &mut out).expect("rules");
        assert!(!rules.bare_lf, "{rules:?}");
    }

    #[test]
    fn a_floor_the_captures_bound_from_below_is_taken_at_the_bound() {
        let head = b"GET / HTTP/1.1\r\nHost: h\r\n".to_vec();
        let truth = MinRate {
            min_read_wait_ms: 1_000,
            ..MinRate::new(500, None)
        };
        let long = format!("X-A: {}\r\n", "a".repeat(4_993)).into_bytes();
        // What is sent, and whether that completes the head.
        type Case = (Vec<(u64, Vec<u8>)>, bool);
        let cases: [Case; 5] = [
            (vec![(0, head.clone())], false),
            (vec![(0, head.clone()), (1_000, long.clone())], false),
            // Given up 2 s after a line: says the floor is not much above 2 s.
            (
                vec![(0, head.clone()), (18_000, b"X-B: 1\r\n".to_vec())],
                false,
            ),
            // Read a second after the last byte before the deadline: says it is at least 1 s.
            (
                vec![
                    (0, head.clone()),
                    (19_900, b"X".to_vec()),
                    (20_900, b"-C: 1\r\n\r\n".to_vec()),
                ],
                true,
            ),
            // The latest give-up of all comes 2 s after its last line.
            (
                vec![
                    (0, head.clone()),
                    (1_000, long),
                    (28_000, b"X-D: 1\r\n".to_vec()),
                ],
                false,
            ),
        ];
        let runs: Vec<RunView> = cases
            .iter()
            .map(|(sends, ends)| {
                let len: usize = sends.iter().map(|(_, b)| b.len()).sum();
                served(
                    20_000,
                    Some(&truth),
                    Phase::Head,
                    b"",
                    sends,
                    ends.then_some(len),
                )
            })
            .collect();
        let policy = ConnPolicy::default();
        let (mut got, mut out) = (ConnPolicy::default(), Vec::new());
        derive_timeouts(&facts_of(&runs, &policy), &mut got, &mut out);
        let found = got.timeouts.header_min_rate.expect("a rate");
        assert_eq!(found.min_read_wait_ms, 1_000, "{out:?}");
        assert_eq!(found.max_read_wait_ms, None, "{out:?}");
        let detail = out
            .iter()
            .find(|r| r.detail.starts_with("timeouts.header_min_rate"))
            .map(|r| r.detail.clone())
            .unwrap_or_default();
        assert!(
            detail.contains("a wait per read of at least 1500 ms to 2000 ms"),
            "{detail}"
        );
    }

    #[test]
    fn a_version_answered_before_the_head_ends_is_derived_from_unfinished_heads() {
        let refused: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        let unsupported: &[u8] =
            b"HTTP/1.1 505 HTTP Version Not Supported\r\nContent-Length: 0\r\n\r\n";
        let case = |sent: &str, answer: Option<&'static [u8]>| match answer {
            Some(answer) => view(
                &[(1_000, Dir::Tx, sent.as_bytes()), (2_000, Dir::Rx, answer)],
                Some(3_000),
            ),
            None => view(&[(1_000, Dir::Tx, sent.as_bytes())], None),
        };
        let whole = |version: &str| format!("GET / {version}\r\nHost: h\r\n\r\n");
        let samples = || {
            vec![
                case(&whole("HTTP/3"), Some(unsupported)),
                case(&whole("HTTP/1"), Some(refused)),
                case(&whole("HTTP/01.1"), Some(refused)),
                case(&whole("HTTP/1.01"), Some(OK)),
            ]
        };
        let derived = |more: Vec<RunView>| {
            let mut runs = samples();
            runs.extend(more);
            let (mut p, mut out) = (ConnPolicy::default(), Vec::new());
            p.parse.version = derive_version(&facts_of(&runs, &p), &p, &mut out);
            derive_version_moment(&facts_of(&runs, &p), &mut p, &mut out);
            p.parse.version
        };
        let answered = derived(vec![case("GET / HTTP/3", Some(unsupported))]);
        assert_eq!(answered.major_decides_above, Some(1));
        assert!(answered.answer_on_deciding_byte);
        // The minor number may be written as the major one may not.
        assert!(!answered.leading_zeros);
        assert_eq!(answered.minor_leading_zeros, Some(true));
        assert!(!derived(Vec::new()).answer_on_deciding_byte);
        // A reference that waited on such a head does not answer at the digit.
        assert!(
            !derived(vec![
                case("GET / HTTP/3", Some(unsupported)),
                case("GET / HTTP/2", None),
            ])
            .answer_on_deciding_byte
        );
    }

    #[test]
    fn a_deciding_major_number_is_derived() {
        let refused: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        let unsupported: &[u8] =
            b"HTTP/1.1 505 HTTP Version Not Supported\r\nContent-Length: 0\r\n\r\n";
        let case = |version: &str, answer: &'static [u8]| {
            let line = format!("GET / {version}\r\nHost: h\r\n\r\n");
            view(
                &[(1_000, Dir::Tx, line.as_bytes()), (2_000, Dir::Rx, answer)],
                Some(3_000),
            )
        };
        let runs = [
            case("HTTP/3", unsupported),
            case("HTTP/2.0x", unsupported),
            case("HTTP/1", refused),
            case("HTTP/1.10", OK),
            case("HTTP/01.1", refused),
        ];
        let policy = ConnPolicy::default();
        let mut out = Vec::new();
        let syntax = derive_version(&facts_of(&runs, &policy), &policy, &mut out);
        assert_eq!(syntax.major_decides_above, Some(1), "{out:?}");
    }
}
