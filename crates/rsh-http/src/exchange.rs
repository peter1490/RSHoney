//! What the handler receives: a parsed [`Request`] or an [`Unparseable`] raw prefix.
//!
//! Also the sans-IO head step shared by the engine and [`parse_request`].

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::anomaly::{Anomaly, AnomalySink, NonHttpKind, Phase};
use crate::body::{BodyFraming, BodyProgress, BodyReader, RequestBody, decide_framing};
use crate::grammar::{HeaderCheck, HeaderChecker, LineCheck, LineChecker};
use crate::head::{HeadScanner, RequestHead, Scan, VersionWatch, parse_head_with};
use crate::policy::{ConnPolicy, SignatureAction};
use crate::raw::RawBytes;
use crate::sniff::{Sniff, invalid_method_byte, sniff};

/// When the parts of a request arrived, in microseconds since the connection started
/// (according to the engine's [`rsh_base::Env`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestTiming {
    pub first_byte_us: u64,
    pub head_done_us: u64,
    /// When body reading stopped; `None` when no body was read.
    pub body_done_us: Option<u64>,
}

/// A request whose head was delimited (by an empty line or as an HTTP/0.9 request).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub head: RequestHead,
    pub body: RequestBody,
    /// Every anomaly of the head and the body, in detection order.
    pub anomalies: Vec<Anomaly>,
    pub timing: RequestTiming,
    /// Whether the client asked for `100-continue`.
    pub expect_continue: bool,
}

/// Why bytes could not be delimited as a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
pub enum UnparseableCause {
    /// Another protocol was recognised.
    NonHttp,
    /// The head was rejected at a byte before it ended: `non_http.cutoff_on_invalid_method_byte`
    /// fired ([`Anomaly::InvalidMethodByte`] first), or the persona's grammar rejected a byte
    /// of the request line (`non_http.request_line_rules`, [`Anomaly::RequestLineRejected`]
    /// first) or of a header line (`non_http.header_line_rules`,
    /// [`Anomaly::HeaderLineRejected`] first).
    InvalidMethodByte,
    /// A size limit was broken before the head ended.
    Limit,
    /// A timeout fired.
    Timeout { phase: Phase },
    /// The client stopped sending.
    Eof { phase: Phase },
}

/// Bytes that do not form a delimited request head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unparseable {
    /// Every byte received for this exchange.
    pub raw: RawBytes,
    pub cause: UnparseableCause,
    /// The anomaly that caused delivery first, then what the best-effort parse found.
    pub anomalies: Vec<Anomaly>,
    /// Best-effort parse of `raw` as a head, when it starts like one.
    pub partial: Option<RequestHead>,
    /// When the first byte arrived (`None` for an idle timeout).
    pub first_byte_us: Option<u64>,
}

/// The two kinds of exchange input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Exchange {
    Request(Box<Request>),
    Unparseable(Box<Unparseable>),
}

/// Input of one call to [`crate::HttpHandler::respond`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeInput {
    /// Zero-based exchange number on this connection.
    pub index: u64,
    /// This is the last exchange `max_requests` allows: the engine closes after it, and the
    /// handler may want to say so (a `Connection: close` header, for example).
    pub last_allowed: bool,
    pub exchange: Exchange,
    /// The engine had read the client's end of stream (half close) when it asked for this
    /// answer. After a complete request it is looked for only when `half_close.detect_ms` is
    /// set (then [`Anomaly::ClientHalfClosed`] is listed too).
    #[serde(default)]
    pub peer_closed: bool,
}

impl ExchangeInput {
    /// The request, if the input is one.
    pub fn request(&self) -> Option<&Request> {
        match &self.exchange {
            Exchange::Request(r) => Some(r),
            Exchange::Unparseable(_) => None,
        }
    }

    /// The unparseable prefix, if the input is one.
    pub fn unparseable(&self) -> Option<&Unparseable> {
        match &self.exchange {
            Exchange::Request(_) => None,
            Exchange::Unparseable(u) => Some(u),
        }
    }

    /// Every anomaly of the input.
    pub fn anomalies(&self) -> &[Anomaly] {
        match &self.exchange {
            Exchange::Request(r) => &r.anomalies,
            Exchange::Unparseable(u) => &u.anomalies,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Sans-IO head step
// ---------------------------------------------------------------------------------------------

/// Outcome of looking at the bytes of a request received so far.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HeadStep {
    NeedMore,
    Complete {
        end: usize,
        http09: bool,
    },
    /// The version was decided at its byte (`parse.version.answer_on_deciding_byte`): the
    /// request is `buf[..end]`, its head complete or not, and nothing after it is read.
    Decided {
        end: usize,
    },
    Limit(Anomaly),
    NonHttp,
    Cutoff,
}

/// Whether the request is delivered as soon as the byte that decides its version arrives. A
/// grammar that judges the line at its end has to see that end first.
fn answers_at_the_byte(policy: &ConnPolicy) -> bool {
    let waits_for_the_line = policy
        .non_http
        .request_line_rules
        .as_ref()
        .is_some_and(|r| r.reject_at_line_end);
    policy.parse.version.answer_on_deciding_byte && !waits_for_the_line
}

/// Head-phase state: signature sniffing, early cutoff and the end-of-head scanner.
#[derive(Debug, Default)]
pub(crate) struct HeadState {
    scanner: HeadScanner,
    sniffed: bool,
    tls_need: Option<usize>,
    method_done: bool,
    line: LineChecker,
    line_done: bool,
    header: HeaderChecker,
    /// The search for the byte that decides the version by its major number, and where it is.
    version: VersionWatch,
    decided: Option<usize>,
    /// Where the empty lines counted so far end, and how many there are.
    leading_end: usize,
    leading_lines: usize,
    /// Anomalies found before the head was parsed (signature, cutoff byte).
    pub(crate) early: Vec<Anomaly>,
}

impl HeadState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn step(&mut self, buf: &[u8], policy: &ConnPolicy) -> HeadStep {
        let limits = &policy.limits;
        let largest = limits.max_head.saturating_add(1);
        if let Some(limit) = limits.max_leading_empty_lines
            && self.too_many_leading(buf, limit)
        {
            // What the bytes before the end of that line say comes first.
            let before = self.leading_end.saturating_sub(1).min(largest);
            if self.rejected(buf.get(..before).unwrap_or(buf), policy) {
                return HeadStep::Cutoff;
            }
            return HeadStep::Limit(if self.leading_end > largest {
                Anomaly::HeadTooLarge {
                    limit: limits.max_head,
                }
            } else {
                Anomaly::TooManyLeadingEmptyLines { limit }
            });
        }
        if !self.sniffed {
            match sniff(buf) {
                Sniff::NeedMore => {}
                Sniff::Http => self.sniffed = true,
                Sniff::NonHttp(kind) => {
                    self.sniffed = true;
                    let tls_len = match kind {
                        NonHttpKind::Tls { record_len, .. } => Some(record_len),
                        _ => None,
                    };
                    self.early.push(Anomaly::NonHttp(kind));
                    match (policy.non_http.on_signature, tls_len) {
                        (SignatureAction::ParseAsHttp, _) => {}
                        (SignatureAction::DeliverAfterRecord, Some(len)) => {
                            let need = usize::from(len).saturating_add(5).min(limits.max_head);
                            self.tls_need = Some(need);
                        }
                        _ => return HeadStep::NonHttp,
                    }
                }
            }
        }
        if let Some(need) = self.tls_need {
            return if buf.len() >= need {
                HeadStep::NonHttp
            } else {
                HeadStep::NeedMore
            };
        }
        let scan = self
            .scanner
            .scan(buf, limits, policy.parse.http09_simple_request);
        // The cutoff and the grammars judge what arrives before a limit is noticed, and
        // nothing after the head, so that the outcome does not depend on how the bytes were
        // split.
        let seen = match &scan {
            Scan::NeedMore => buf.len(),
            Scan::Complete { end, .. } => *end,
            Scan::Limit(_) => self.scanner.limit_at(),
        };
        // Nothing after the byte that decides the version is judged, whenever the request is
        // answered.
        if self.decided.is_none() {
            self.decided = self
                .version
                .step(buf.get(..seen).unwrap_or(buf), &policy.parse.version);
            if let Some(at) = self.decided {
                self.line.judge_up_to(at);
            }
        }
        let answered = self.decided.filter(|_| answers_at_the_byte(policy));
        let judged = answered.map_or(seen, |d| seen.min(d.saturating_add(1)));
        if self.rejected(buf.get(..judged).unwrap_or(buf), policy) {
            return HeadStep::Cutoff;
        }
        match scan {
            _ if answered.is_some() => HeadStep::Decided { end: seen },
            Scan::NeedMore => HeadStep::NeedMore,
            Scan::Complete { end, http09 } => HeadStep::Complete { end, http09 },
            Scan::Limit(a) => HeadStep::Limit(a),
        }
    }

    /// Counts the empty lines `buf` starts with; true when there are more than `limit`.
    fn too_many_leading(&mut self, buf: &[u8], limit: usize) -> bool {
        while self.leading_lines <= limit {
            let len = match buf.get(self.leading_end..).unwrap_or_default() {
                [b'\n', ..] => 1,
                [b'\r', b'\n', ..] => 2,
                _ => return false,
            };
            self.leading_end = self.leading_end.saturating_add(len);
            self.leading_lines = self.leading_lines.saturating_add(1);
        }
        true
    }

    /// Whether the cutoff or the persona's grammar refuses a byte of `buf`; if so, says why
    /// in `early`. The first byte refused by either decides, the cutoff on a tie.
    fn rejected(&mut self, buf: &[u8], policy: &ConnPolicy) -> bool {
        let cutoff = if policy.non_http.cutoff_on_invalid_method_byte && !self.method_done {
            self.method_done = self.scanner.request_line_done();
            let line = self.scanner.headers_from().unwrap_or(buf.len());
            invalid_method_byte(buf.get(..line).unwrap_or(buf))
        } else {
            None
        };
        if !self.line_done
            && let Some(rules) = &policy.non_http.request_line_rules
        {
            match self.line.step(buf, rules) {
                LineCheck::NeedMore => {}
                LineCheck::Done => self.line_done = true,
                LineCheck::Reject { offset, byte, part } => {
                    // Whichever is noticed first as the bytes arrive: a grammar that waits
                    // for the end of the line says nothing before a cutoff.
                    if cutoff.is_none_or(|(at, _)| self.line.reported_at(offset) < at) {
                        self.early
                            .push(Anomaly::RequestLineRejected { offset, byte, part });
                        return true;
                    }
                }
            }
        }
        if let Some((offset, byte)) = cutoff {
            self.early.push(Anomaly::InvalidMethodByte { offset, byte });
            return true;
        }
        if (self.decided.is_none() || !answers_at_the_byte(policy))
            && let Some(rules) = &policy.non_http.header_line_rules
            && let Some(from) = self.scanner.headers_from()
            && let HeaderCheck::Reject {
                line,
                offset,
                byte,
                part,
            } = self.header.step(buf, from, rules)
        {
            self.early.push(Anomaly::HeaderLineRejected {
                line,
                offset,
                byte,
                part,
            });
            return true;
        }
        false
    }
}

/// A parsed head with its framing decision; the anomaly list is still open for the body.
pub(crate) struct ParsedHead {
    pub(crate) head: RequestHead,
    pub(crate) sink: AnomalySink,
    pub(crate) framing: BodyFraming,
    pub(crate) expect_continue: bool,
}

pub(crate) fn parse_complete_head(
    raw: Bytes,
    http09: bool,
    early: Vec<Anomaly>,
    policy: &ConnPolicy,
) -> ParsedHead {
    let mut sink = AnomalySink::new(policy.limits.max_anomalies);
    for a in early {
        sink.push(a);
    }
    let head = parse_head_with(raw, http09, &policy.parse.version, &mut sink);
    let (framing, expect_continue) =
        decide_framing(&head, policy.parse.framing_precedence, &mut sink);
    ParsedHead {
        head,
        sink,
        framing,
        expect_continue,
    }
}

/// The body of a request the engine does not read: complete only when none was declared.
pub(crate) fn unread_body(framing: BodyFraming) -> RequestBody {
    RequestBody {
        complete: !framing.has_body(),
        ..RequestBody::empty(framing)
    }
}

/// Builds an [`Unparseable`] from every byte received for an exchange.
pub(crate) fn unparseable(
    raw: Bytes,
    cause: UnparseableCause,
    first: Vec<Anomaly>,
    first_byte_us: Option<u64>,
    policy: &ConnPolicy,
) -> Unparseable {
    let mut sink = AnomalySink::new(policy.limits.max_anomalies);
    for a in first {
        sink.push(a);
    }
    let partial = if cause == UnparseableCause::NonHttp || raw.is_empty() {
        None
    } else {
        Some(parse_head_with(
            raw.clone(),
            false,
            &policy.parse.version,
            &mut sink,
        ))
    };
    Unparseable {
        raw: RawBytes(raw),
        cause,
        anomalies: sink.finish(),
        partial,
        first_byte_us,
    }
}

/// Classifies leftover bytes after a request.
pub(crate) fn leftover_anomaly(rest: &[u8]) -> Option<Anomaly> {
    let first = *rest.first()?;
    let starts_request = first == b'\r' || first == b'\n' || crate::head::is_tchar(first);
    Some(if starts_request {
        Anomaly::PipelinedData { len: rest.len() }
    } else {
        Anomaly::TrailingGarbage { len: rest.len() }
    })
}

// ---------------------------------------------------------------------------------------------
// One-shot parser
// ---------------------------------------------------------------------------------------------

/// Result of [`parse_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// A request and the number of input bytes it used. `body.complete` is false when the
    /// input ended inside the body or the body broke a limit or its framing.
    Request {
        request: Box<Request>,
        consumed: usize,
    },
    /// The bytes cannot be delimited as a request (non-HTTP, cutoff, limit).
    Unparseable(Box<Unparseable>),
    /// The head has not ended within `input`.
    Incomplete,
}

/// Parses one request from the start of `input` exactly as the engine would, without I/O,
/// hooks or timing. For tests, corpus tooling and offline analysis of captures.
pub fn parse_request(input: &[u8], policy: &ConnPolicy) -> Parsed {
    let mut state = HeadState::new();
    let step = state.step(input, policy);
    let early = std::mem::take(&mut state.early);
    let all = Bytes::copy_from_slice(input);
    match step {
        HeadStep::NeedMore => Parsed::Incomplete,
        HeadStep::NonHttp => Parsed::Unparseable(Box::new(unparseable(
            all,
            UnparseableCause::NonHttp,
            early,
            Some(0),
            policy,
        ))),
        HeadStep::Cutoff => Parsed::Unparseable(Box::new(unparseable(
            all,
            UnparseableCause::InvalidMethodByte,
            early,
            Some(0),
            policy,
        ))),
        HeadStep::Limit(a) => {
            let mut first = early;
            first.push(a);
            Parsed::Unparseable(Box::new(unparseable(
                all,
                UnparseableCause::Limit,
                first,
                Some(0),
                policy,
            )))
        }
        HeadStep::Decided { end } => {
            // The answer is given on the version: every byte counts as this request's.
            let end = end.min(all.len());
            let mut p = parse_complete_head(all.slice(..end), false, early, policy);
            if let Some(a) = all.get(end..).and_then(leftover_anomaly) {
                p.sink.push(a);
            }
            let expect_continue = p.expect_continue;
            Parsed::Request {
                request: Box::new(Request {
                    head: p.head,
                    body: unread_body(p.framing),
                    anomalies: p.sink.finish(),
                    timing: RequestTiming::default(),
                    expect_continue,
                }),
                consumed: all.len(),
            }
        }
        HeadStep::Complete { end, http09 } => {
            let end = end.min(all.len());
            let mut p = parse_complete_head(all.slice(..end), http09, early, policy);
            let rest = all.slice(end..);
            let mut reader = BodyReader::new(p.framing, &policy.limits);
            let progress = reader.advance(&rest, &mut p.sink);
            let used = reader.consumed().min(rest.len());
            let complete = progress == BodyProgress::Done;
            let raw = if progress == BodyProgress::NeedMore {
                rest.clone()
            } else {
                rest.slice(..used)
            };
            let consumed = end.saturating_add(raw.len());
            let body = reader.finish(raw, complete, &mut p.sink);
            if let Some(a) = all.get(consumed..).and_then(leftover_anomaly) {
                p.sink.push(a);
            }
            let expect_continue = p.expect_continue;
            Parsed::Request {
                request: Box::new(Request {
                    head: p.head,
                    body,
                    anomalies: p.sink.finish(),
                    timing: RequestTiming::default(),
                    expect_continue,
                }),
                consumed,
            }
        }
    }
}
