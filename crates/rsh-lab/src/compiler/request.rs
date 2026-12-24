//! Requests as the runtime sees them.
//!
//! The compiler and the replica adapter ([`crate::replica`]) build the runtime's
//! [`HttpRequestView`] with the same functions, so a route compiled from a capture matches the
//! live request the engine delivers for the same bytes.

use std::ops::Range;

use bytes::Bytes;
use rsh_http::{
    Anomaly, ConnPolicy, Exchange, Parsed, Request, RequestHead, Unparseable, UnparseableCause,
    parse_request,
};
use rsh_profile::HttpRequestView;

use crate::capture::model::{Dir, ProbeRun};
use crate::capture::view::RunView;
use crate::util::find;

/// Body bytes kept in a request view (the runtime inspects at most its own limit).
pub const MAX_VIEW_BODY: usize = 64 * 1024;
/// Longest method token taken from an unparseable request.
const MAX_TOKEN_METHOD: usize = 32;
/// Longest target token taken from an unparseable request.
const MAX_TOKEN_TARGET: usize = 1024;
/// Most exchanges read from one run.
pub const MAX_EXCHANGES: usize = 256;

/// One request found in a run's transmitted bytes.
#[derive(Clone, Debug)]
pub struct ExchangeView {
    /// Position in the connection, from 0.
    pub index: usize,
    /// Bytes of the run's tx stream that form this request.
    pub tx: Range<usize>,
    /// What the runtime sees.
    pub view: HttpRequestView,
    /// Span of the method in the tx stream.
    pub method_span: Range<usize>,
    /// Span of the request-target in the tx stream.
    pub target_span: Range<usize>,
    /// `false` when the bytes could not be delimited as an HTTP request.
    pub parsed: bool,
    /// The body is not waiting for more bytes: it arrived completely by its framing, or its
    /// framing broke (the engine answers either way). `false`: the client's bytes ended inside
    /// the body, so the engine never delivers the request. `true` for unparseable bytes.
    pub body_complete: bool,
}

impl ExchangeView {
    /// Whether the engine delivered these bytes as unparseable because a head size limit was
    /// broken.
    pub fn is_limit(&self) -> bool {
        !self.parsed && self.view.anomalies.iter().any(|a| a == "limit")
    }
}

/// Bytes after the last complete request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tail {
    pub tx: Range<usize>,
    /// The head had not ended (`true`), or the bytes were unparseable (`false`).
    pub incomplete: bool,
}

/// Kebab-case name of an engine anomaly (`bare_lf` → `bare-lf`).
pub fn anomaly_name<T: serde::Serialize>(a: &T) -> String {
    serde_json::to_value(a)
        .ok()
        .and_then(|v| {
            v.get("kind")
                .and_then(|k| k.as_str())
                .map(|s| s.replace('_', "-"))
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

fn cause_name(c: &UnparseableCause) -> &'static str {
    match c {
        UnparseableCause::NonHttp => "non-http",
        UnparseableCause::InvalidMethodByte => "invalid-method-byte",
        UnparseableCause::Limit => "limit",
        UnparseableCause::Timeout { .. } => "timeout",
        UnparseableCause::Eof { .. } => "eof",
    }
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

/// View of a parsed request.
pub fn view_of_request(r: &Request) -> HttpRequestView {
    let data = &r.body.data.0;
    let keep = data.len().min(MAX_VIEW_BODY);
    let mut anomalies = Vec::new();
    for a in &r.anomalies {
        push_unique(&mut anomalies, anomaly_name(a));
    }
    HttpRequestView {
        method: r.head.method.0.clone(),
        target: r.head.target.0.clone(),
        version: r
            .head
            .version
            .as_ref()
            .map(|v| v.0.clone())
            .unwrap_or_default(),
        headers: r
            .head
            .headers
            .iter()
            .map(|h| (h.name.0.clone(), h.value.0.clone()))
            .collect(),
        body: data.slice(..keep),
        body_length: u64::try_from(data.len()).unwrap_or(u64::MAX),
        anomalies,
    }
}

/// View of a request head whose body has not been read (the engine's `before_body` call):
/// the same view as [`view_of_request`] with an empty body.
pub fn view_of_head(head: &RequestHead, anomalies: &[Anomaly]) -> HttpRequestView {
    let mut names = Vec::new();
    for a in anomalies {
        push_unique(&mut names, anomaly_name(a));
    }
    HttpRequestView {
        method: head.method.0.clone(),
        target: head.target.0.clone(),
        version: head
            .version
            .as_ref()
            .map(|v| v.0.clone())
            .unwrap_or_default(),
        headers: head
            .headers
            .iter()
            .map(|h| (h.name.0.clone(), h.value.0.clone()))
            .collect(),
        body: Bytes::new(),
        body_length: 0,
        anomalies: names,
    }
}

/// Anomalies the engine finds only while reading a body or after it: absent from the view of
/// its `before_body` call.
const BODY_PHASE: [&str; 14] = [
    "body-too-large",
    "trailers-too-large",
    "bad-chunk-size",
    "chunk-size-overflow",
    "chunk-line-too-long",
    "chunk-size-whitespace",
    "chunk-extension",
    "chunk-missing-crlf",
    "chunk-bare-lf",
    "incomplete-at-timeout",
    "incomplete-at-eof",
    "client-half-closed",
    "pipelined-data",
    "trailing-garbage",
];

/// The view of a complete request as the engine's `before_body` call shows it: the head and
/// its framing anomalies, no body (see [`view_of_head`]).
pub fn head_view(v: &HttpRequestView) -> HttpRequestView {
    let mut h = v.clone();
    h.body = Bytes::new();
    h.body_length = 0;
    h.anomalies.retain(|a| !BODY_PHASE.contains(&a.as_str()));
    h
}

/// Whether the engine asks the handler for an answer on the head (`before_body`): the head
/// announces a body (`Transfer-Encoding`, or a `Content-Length` other than 0) or carries
/// `Expect`.
pub fn asks_before_body(v: &HttpRequestView) -> bool {
    v.headers.iter().any(|(n, val)| {
        n.eq_ignore_ascii_case(b"transfer-encoding")
            || n.eq_ignore_ascii_case(b"expect")
            || (n.eq_ignore_ascii_case(b"content-length")
                && std::str::from_utf8(val)
                    .ok()
                    .and_then(|t| t.trim().parse::<u64>().ok())
                    .is_none_or(|l| l > 0))
    })
}

/// First two whitespace-delimited tokens of the first line (bounded).
fn tokens(raw: &[u8]) -> (Range<usize>, Range<usize>) {
    let line_end = raw
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .unwrap_or(raw.len());
    let line = raw.get(..line_end).unwrap_or(&[]);
    let m_end = line
        .iter()
        .position(|&b| b == b' ' || b == b'\t')
        .unwrap_or(line.len())
        .min(MAX_TOKEN_METHOD);
    let mut t_start = m_end;
    while line.get(t_start).is_some_and(|&b| b == b' ' || b == b'\t') {
        t_start += 1;
    }
    let rest = line.get(t_start..).unwrap_or(&[]);
    let t_len = rest
        .iter()
        .position(|&b| b == b' ' || b == b'\t')
        .unwrap_or(rest.len())
        .min(MAX_TOKEN_TARGET);
    (0..m_end, t_start..t_start.saturating_add(t_len))
}

/// View of bytes the engine could not delimit: the first two tokens of the first line, no
/// headers, no body, anomalies `unparseable` and the cause.
pub fn view_of_unparseable(u: &Unparseable) -> HttpRequestView {
    let raw = &u.raw.0;
    let (m, t) = tokens(raw);
    let mut anomalies = vec!["unparseable".to_owned(), cause_name(&u.cause).to_owned()];
    for a in &u.anomalies {
        push_unique(&mut anomalies, anomaly_name(a));
    }
    HttpRequestView {
        method: raw.slice(m.start.min(raw.len())..m.end.min(raw.len())),
        target: raw.slice(t.start.min(raw.len())..t.end.min(raw.len())),
        version: Bytes::new(),
        headers: Vec::new(),
        body: Bytes::new(),
        body_length: 0,
        anomalies,
    }
}

/// Anomalies after which the engine stops reading a body and answers the request.
const BODY_BREAKS: [&str; 6] = [
    "body-too-large",
    "trailers-too-large",
    "bad-chunk-size",
    "chunk-size-overflow",
    "chunk-line-too-long",
    "chunk-missing-crlf",
];

/// Whether the request's body framing broke (rather than the input ending inside it).
fn body_broken(r: &Request) -> bool {
    r.anomalies
        .iter()
        .any(|a| BODY_BREAKS.contains(&anomaly_name(a).as_str()))
}

/// View of an exchange delivered by the engine.
pub fn view_of_exchange(e: &Exchange) -> HttpRequestView {
    match e {
        Exchange::Request(r) => view_of_request(r),
        Exchange::Unparseable(u) => view_of_unparseable(u),
    }
}

/// Offsets in the tx stream where a burst of consecutive `send` steps ends, in order. The
/// engine cannot see bytes of a later burst while it parses a request of an earlier one.
pub fn send_bounds(run: &ProbeRun) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    let mut steps = run.steps.iter().peekable();
    while let Some(s) = steps.next() {
        let Some([_, end]) = s.tx else { continue };
        let next_sends = steps.peek().is_some_and(|n| n.tx.is_some());
        if !next_sends {
            let end = usize::try_from(end).unwrap_or(usize::MAX);
            if out.last().is_none_or(|&l| end > l) {
                out.push(end);
            }
        }
    }
    out
}

/// Offsets, in the rx bytes of `step`, where a response to a `HEAD` request of the run starts
/// ([`crate::segment::SegmentOptions::bodiless`]).
pub fn bodiless_in_step(r: &RunView, step: usize) -> Vec<usize> {
    let (ex, _) = split_exchanges(&r.tx, &send_bounds(&r.run), &ConnPolicy::default());
    if !ex.iter().any(|e| e.view.method.as_ref() == b"HEAD") {
        return Vec::new();
    }
    let methods: Vec<&[u8]> = ex.iter().map(|e| e.view.method.as_ref()).collect();
    let range = r.step_rx_range(step);
    crate::segment::head_answers(&r.rx, &methods)
        .into_iter()
        .filter(|o| range.contains(o))
        .map(|o| o - range.start)
        .collect()
}

/// Splits a run's transmitted bytes into requests, as the engine would read them. `bounds`
/// are the ends of send bursts ([`send_bounds`]); each request is parsed with only the bytes
/// up to the end of the burst it ends in, so stream-context anomalies (`pipelined-data`) are
/// the ones the engine reports live. Empty `bounds`: all bytes arrive at once.
/// The exchange the engine hands to the handler for an incomplete head when the client
/// half-closed after it and the policy delegates (`eof.incomplete_head: delegate`): unparseable,
/// cause end of stream. `None` when the tail is not an incomplete head or the engine closes.
pub fn eof_exchange(
    tx: &[u8],
    tail: &Tail,
    index: usize,
    policy: &ConnPolicy,
) -> Option<ExchangeView> {
    if !tail.incomplete || policy.eof.incomplete_head != rsh_http::OnEof::Delegate {
        return None;
    }
    let phase = rsh_http::Phase::Head;
    delegated_head(
        tx,
        tail,
        index,
        UnparseableCause::Eof { phase },
        Anomaly::IncompleteAtEof { phase },
    )
}

/// The header timeout rule the engine applies to an incomplete head of `bytes`: before the
/// request line has ended (leading empty lines do not count), the consequence is
/// `header_before_request_line` when the policy sets it.
pub fn header_rule(policy: &ConnPolicy, bytes: &[u8]) -> Option<rsh_http::TimeoutRule> {
    let rule = policy.timeouts.header.as_ref()?;
    let start = bytes
        .iter()
        .take_while(|b| matches!(b, b'\r' | b'\n'))
        .count();
    let line_ended = bytes.get(start..).is_some_and(|b| b.contains(&b'\n'));
    Some(match &policy.timeouts.header_before_request_line {
        Some(before) if !line_ended => rsh_http::TimeoutRule {
            after_ms: rule.after_ms,
            on_fire: before.clone(),
        },
        _ => rule.clone(),
    })
}

/// The exchange the engine hands to the handler when the header timeout fires on an incomplete
/// head and the policy delegates it (`timeouts.header.on_fire: delegate`, or
/// `header_before_request_line` while the request line has not ended).
pub fn timeout_exchange(
    tx: &[u8],
    tail: &Tail,
    index: usize,
    policy: &ConnPolicy,
) -> Option<ExchangeView> {
    let rule = header_rule(policy, tx.get(tail.tx.clone())?)?;
    if !tail.incomplete || rule.on_fire != rsh_http::OnTimeout::Delegate {
        return None;
    }
    let phase = rsh_http::Phase::Head;
    delegated_head(
        tx,
        tail,
        index,
        UnparseableCause::Timeout { phase },
        Anomaly::IncompleteAtTimeout { phase },
    )
}

fn delegated_head(
    tx: &[u8],
    tail: &Tail,
    index: usize,
    cause: UnparseableCause,
    anomaly: Anomaly,
) -> Option<ExchangeView> {
    let raw = bytes::Bytes::copy_from_slice(tx.get(tail.tx.clone())?);
    let u = Unparseable {
        raw: rsh_http::RawBytes(raw.clone()),
        cause,
        anomalies: vec![anomaly],
        partial: None,
        first_byte_us: None,
    };
    let (m, t) = tokens(&raw);
    let pos = tail.tx.start;
    Some(ExchangeView {
        index,
        tx: tail.tx.clone(),
        view: view_of_unparseable(&u),
        method_span: pos + m.start..pos + m.end,
        target_span: pos + t.start..pos + t.end,
        parsed: false,
        body_complete: true,
    })
}

/// [`split_exchanges`] of a run's client bytes, plus the exchange the engine delegates for an
/// incomplete head the client half-closed after (format-2 `shutdown`), or that the header
/// timeout cut and the server answered, when the policy says so.
pub fn split_run(
    tx: &[u8],
    run: &ProbeRun,
    policy: &ConnPolicy,
) -> (Vec<ExchangeView>, Option<Tail>) {
    let (mut ex, tail) = split_exchanges(tx, &send_bounds(run), policy);
    if run.steps.iter().any(|s| s.kind == "shutdown")
        && let Some(t) = &tail
        && let Some(e) = eof_exchange(tx, t, ex.len(), policy)
    {
        ex.push(e);
        return (ex, None);
    }
    if let Some(e) = cut_by_a_timer(tx, run, policy) {
        return (vec![e], None);
    }
    if ex.is_empty()
        && run.events.iter().any(|e| e.dir == Dir::Rx)
        && let Some(t) = &tail
        && let Some(e) = timeout_exchange(tx, t, 0, policy)
    {
        return (vec![e], None);
    }
    (ex, tail)
}

/// An answer the reference began this long after the client's last write before it was made
/// by a timer, not on reading that write.
const TIMER_ANSWER_US: u64 = 1_000_000;

/// The exchange of a first request the reference answered on a timer before it had it whole:
/// what the engine holds when the same timer fires. A head still incomplete then is delegated
/// as unparseable (the client may have finished it afterwards); an incomplete body is delivered
/// as it is, with the anomaly the engine reports.
fn cut_by_a_timer(tx: &[u8], run: &ProbeRun, policy: &ConnPolicy) -> Option<ExchangeView> {
    let answer = run.events.iter().find(|e| e.dir == Dir::Rx)?.t_us;
    let (mut sent, mut last) = (0u64, 0u64);
    for e in run
        .events
        .iter()
        .filter(|e| e.dir == Dir::Tx && e.t_us <= answer)
    {
        sent = sent.max(e.off.saturating_add(e.len));
        last = last.max(e.t_us);
    }
    if answer.saturating_sub(last) < TIMER_ANSWER_US {
        return None;
    }
    let sent = usize::try_from(sent).ok()?;
    let part = tx.get(..sent)?;
    let (mut ex, tail) = split_exchanges(part, &[], policy);
    match (ex.len(), tail) {
        // A head the client did not finish later either is left to the caller.
        (0, Some(t)) if sent < tx.len() => timeout_exchange(part, &t, 0, policy),
        (1, None) => {
            let delegated = policy
                .timeouts
                .body
                .as_ref()
                .is_some_and(|r| r.on_fire == rsh_http::OnTimeout::Delegate);
            let mut e = ex
                .pop()
                .filter(|e| e.parsed && !e.body_complete && delegated)?;
            push_unique(&mut e.view.anomalies, "incomplete-at-timeout".to_owned());
            e.body_complete = true;
            Some(e)
        }
        _ => None,
    }
}

pub fn split_exchanges(
    tx: &[u8],
    bounds: &[usize],
    policy: &ConnPolicy,
) -> (Vec<ExchangeView>, Option<Tail>) {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < tx.len() && out.len() < MAX_EXCHANGES {
        let rest = tx.get(pos..).unwrap_or(&[]);
        match parse_request(rest, policy) {
            Parsed::Request {
                mut request,
                consumed,
            } => {
                let consumed = consumed.clamp(1, rest.len());
                let end = pos.saturating_add(consumed);
                let limit = bounds
                    .iter()
                    .copied()
                    .find(|&b| b >= end)
                    .unwrap_or(tx.len())
                    .min(tx.len());
                if limit < tx.len()
                    && let Some(avail) = tx.get(pos..limit)
                    && let Parsed::Request {
                        request: live,
                        consumed: c,
                    } = parse_request(avail, policy)
                    && c.clamp(1, avail.len()) == consumed
                {
                    request = live;
                }
                let head = &request.head;
                let line_off = head.leading.0.len();
                let line = &head.request_line.0;
                let m_off = find(line, &head.method.0).unwrap_or(0);
                let m_start = pos + line_off + m_off;
                let m_end = m_start + head.method.0.len();
                let after = line.get(m_off + head.method.0.len()..).unwrap_or(&[]);
                let t_rel = if head.target.0.is_empty() {
                    0
                } else {
                    find(after, &head.target.0).unwrap_or(0)
                };
                let t_start = m_end + t_rel;
                let t_end = t_start + head.target.0.len();
                out.push(ExchangeView {
                    index: out.len(),
                    tx: pos..pos + consumed,
                    view: view_of_request(&request),
                    method_span: m_start..m_end,
                    target_span: t_start..t_end,
                    parsed: true,
                    body_complete: request.body.complete || body_broken(&request),
                });
                pos += consumed;
            }
            Parsed::Unparseable(u) => {
                let view = view_of_unparseable(&u);
                let (m, t) = tokens(rest);
                out.push(ExchangeView {
                    index: out.len(),
                    tx: pos..tx.len(),
                    view,
                    method_span: pos + m.start..pos + m.end,
                    target_span: pos + t.start..pos + t.end,
                    parsed: false,
                    body_complete: true,
                });
                return (out, None);
            }
            Parsed::Incomplete => {
                return (
                    out,
                    Some(Tail {
                        tx: pos..tx.len(),
                        incomplete: true,
                    }),
                );
            }
        }
    }
    let tail = (pos < tx.len()).then_some(Tail {
        tx: pos..tx.len(),
        incomplete: false,
    });
    (out, tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_pipelined_requests_with_spans() {
        let tx = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nPOST /b?q=1 HTTP/1.0\r\nContent-Length: 2\r\n\r\nhi";
        let (ex, tail) = split_exchanges(tx, &[], &ConnPolicy::default());
        assert!(tail.is_none());
        assert_eq!(ex.len(), 2);
        let a = &ex[0];
        assert_eq!(&tx[a.method_span.clone()], b"GET");
        assert_eq!(&tx[a.target_span.clone()], b"/a");
        assert_eq!(a.view.headers.len(), 1);
        let b = &ex[1];
        assert_eq!(&tx[b.target_span.clone()], b"/b?q=1");
        assert_eq!(&b.view.body[..], b"hi");
        assert_eq!(&b.view.version[..], b"HTTP/1.0");
        assert_eq!(b.tx.end, tx.len());
    }

    #[test]
    fn requests_of_later_bursts_are_not_pipelined() {
        let tx = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n";
        let first = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".len();
        let pipelined =
            |ex: &[ExchangeView]| ex[0].view.anomalies.iter().any(|a| a == "pipelined-data");
        let (one_burst, _) = split_exchanges(tx, &[], &ConnPolicy::default());
        assert!(pipelined(&one_burst), "{:?}", one_burst[0].view.anomalies);
        let (two_bursts, _) = split_exchanges(tx, &[first, tx.len()], &ConnPolicy::default());
        assert_eq!(two_bursts.len(), 2);
        assert!(
            !pipelined(&two_bursts),
            "{:?}",
            two_bursts[0].view.anomalies
        );
        assert_eq!(two_bursts[0].tx, 0..first);
    }

    #[test]
    fn incomplete_head_is_a_tail() {
        let tx = b"GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /slow HTTP/1.1\r\nHo";
        let (ex, tail) = split_exchanges(tx, &[], &ConnPolicy::default());
        assert_eq!(ex.len(), 1);
        assert_eq!(tail.map(|t| t.incomplete), Some(true));
    }

    #[test]
    fn anomalies_are_kebab_case() {
        let tx = b"GET / HTTP/1.1\nHost: x\n\n";
        let (ex, _) = split_exchanges(tx, &[], &ConnPolicy::default());
        assert!(
            ex[0].view.anomalies.iter().any(|a| a == "bare-lf"),
            "{:?}",
            ex[0].view.anomalies
        );
    }
}
