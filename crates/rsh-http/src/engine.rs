//! The connection engine: reads exchanges, asks the handler, writes plans byte for byte.
//!
//! A client that can no longer be answered (a write failed, or a read error) may have sent
//! more than was read: the engine reads it, within `limits.close_grace_ms` and
//! `limits.close_grace_bytes`, and records every request of it without asking the handler
//! for an answer.
//!
//! Waiting (timeouts, plan delays) uses the tokio clock, so tests can pause and advance it;
//! timestamps in events come from [`rsh_base::Env::monotonic`].

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rsh_base::{ConnInfo, Env, Io};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::anomaly::{Anomaly, AnomalySink, Phase};
use crate::auth::{authorizations, basic_credential, digest_credential};
use crate::body::{BodyFraming, BodyProgress, BodyReader, RequestBody};
use crate::edit::edit_response_head;
use crate::event::{EndReason, HttpEvent, HttpSummary, PlanSource};
use crate::exchange::{
    Exchange, ExchangeInput, HeadState, HeadStep, Request, RequestTiming, UnparseableCause,
    leftover_anomaly, parse_complete_head, unparseable, unread_body,
};
use crate::handler::{BodyAction, BodyInfo, HttpHandler, TakenStream};
use crate::pace::{Pace, head_counted, line_end_after};
use crate::plan::{After, Payload, ResponsePlan};
use crate::policy::{
    ConnPolicy, ContinueWhenBodyArrived, FramingErrorAction, HeaderTimerStart, LeftoverAction,
    LingerOnClose, MinRate, OnEof, OnHalfClose, OnLimit, OnTimeout, PolicyError, TimeoutRule,
};

/// Failure to serve a connection at all. Peer behaviour (resets, timeouts, garbage) is not an
/// error: it ends the connection with an [`EndReason`].
#[derive(Debug, Error)]
pub enum HttpError {
    #[error("invalid connection policy: {0}")]
    Policy(#[from] PolicyError),
}

/// Result of [`serve_connection_with_abort`].
pub struct Served<I> {
    pub summary: HttpSummary,
    /// The stream, handed back when the last plan asked for an abortive close
    /// ([`After::Reset`]). The caller resets it: for a `TcpStream`, `set_zero_linger()` then
    /// drop.
    pub reset: Option<I>,
}

impl<I> std::fmt::Debug for Served<I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Served")
            .field("summary", &self.summary)
            .field("reset", &self.reset.is_some())
            .finish()
    }
}

/// Serves one HTTP/1.x connection until it ends.
///
/// The engine never binds or listens, never adds a byte to a plan, and never rejects input:
/// every exchange goes to `handler`. An [`After::Reset`] plan degrades to dropping the stream;
/// use [`serve_connection_with_abort`] to reset it properly.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    policy: Arc<ConnPolicy>,
    handler: Arc<dyn HttpHandler>,
    env: Arc<dyn Env>,
) -> Result<HttpSummary, HttpError> {
    serve_connection_with_abort(io, conn, policy, handler, env)
        .await
        .map(|s| s.summary)
}

/// As [`serve_connection`], and hands the stream back when a plan asks for an abortive close.
pub async fn serve_connection_with_abort<I: Io>(
    io: I,
    conn: ConnInfo,
    policy: Arc<ConnPolicy>,
    handler: Arc<dyn HttpHandler>,
    env: Arc<dyn Env>,
) -> Result<Served<I>, HttpError> {
    policy.validate()?;
    let origin = env.monotonic();
    let mut stats = Stats::default();
    let engine = Engine {
        io,
        buf: BytesMut::new(),
        tmp: vec![0u8; policy.limits.read_chunk],
        conn: &conn,
        policy: &policy,
        handler: handler.as_ref(),
        env: env.as_ref(),
        origin,
        accepted: Instant::now(),
        shut: false,
        peer_eof: false,
        gone: None,
    };
    let max = Duration::from_millis(policy.timeouts.max_connection_ms);
    let outcome = tokio::time::timeout(max, engine.run(&mut stats)).await;
    let (end, reset) = match outcome {
        Ok(Outcome::Ended(reason)) => (reason, None),
        Ok(Outcome::Reset(io)) => (
            EndReason::Plan {
                after: After::Reset,
            },
            Some(io),
        ),
        Err(_) => (EndReason::MaxDuration, None),
    };
    let summary = HttpSummary {
        exchanges: stats.exchanges,
        requests: stats.requests,
        bytes_in: stats.bytes_in,
        bytes_out: stats.bytes_out,
        duration_us: micros(env.monotonic().saturating_sub(origin)),
        end,
    };
    tracing::debug!(
        peer = %conn.peer,
        exchanges = summary.exchanges,
        bytes_in = summary.bytes_in,
        bytes_out = summary.bytes_out,
        end = ?summary.end,
        "http connection ended"
    );
    handler.on_event(
        &conn,
        &HttpEvent::ConnectionEnded {
            summary: summary.clone(),
        },
    );
    Ok(Served { summary, reset })
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

fn deadline(rule: Option<&TimeoutRule>) -> Option<Instant> {
    rule.and_then(|r| in_ms(r.after_ms))
}

/// The deadline of a phase that started at `start`, after `bytes` were received during it
/// (a minimum rate extends the timeout with them).
fn phase_deadline(
    start: Instant,
    rule: Option<&TimeoutRule>,
    rate: Option<&MinRate>,
    bytes: u64,
) -> Option<Instant> {
    let r = rule?;
    let ms = match rate {
        Some(rate) => rate.extended_ms(r.after_ms, bytes),
        None => r.after_ms,
    };
    start.checked_add(Duration::from_millis(ms))
}

/// Whether an interim payload is a `100 Continue`.
fn is_continue(payload: &Payload) -> bool {
    let bytes = payload.to_bytes();
    let mut tokens = bytes.splitn(3, |&b| b == b' ' || b == b'\r' || b == b'\n');
    tokens.next().is_some_and(|v| v.starts_with(b"HTTP/")) && tokens.next() == Some(b"100")
}

/// The earlier of two optional deadlines, and whether it is the second one.
fn earliest(a: Option<Instant>, b: Option<Instant>) -> (Option<Instant>, bool) {
    match (a, b) {
        (Some(x), Some(y)) if y < x => (Some(y), true),
        (Some(x), _) => (Some(x), false),
        (None, Some(y)) => (Some(y), true),
        (None, None) => (None, false),
    }
}

fn overdue(until: Option<Instant>) -> bool {
    until.is_some_and(|u| Instant::now() >= u)
}

/// The header timeout that applies to a head of which `received` has arrived.
fn header_timeout<'a>(p: &'a ConnPolicy, received: &[u8]) -> Option<Cow<'a, TimeoutRule>> {
    let rule = p.timeouts.header.as_ref()?;
    let empty_lines = received
        .iter()
        .take_while(|b| matches!(b, b'\r' | b'\n'))
        .count();
    let line_done = received
        .get(empty_lines..)
        .is_some_and(|rest| rest.contains(&b'\n'));
    match &p.timeouts.header_before_request_line {
        Some(on_fire) if !line_done => Some(Cow::Owned(TimeoutRule {
            after_ms: rule.after_ms,
            on_fire: on_fire.clone(),
        })),
        _ => Some(Cow::Borrowed(rule)),
    }
}

/// `ms` from now; `None` when that is beyond what the clock can represent (no deadline).
fn in_ms(ms: u64) -> Option<Instant> {
    Instant::now().checked_add(Duration::from_millis(ms))
}

/// Runs `fut` until `until`, or without limit when `until` is `None`.
async fn timeout_opt<F: std::future::Future>(
    until: Option<Instant>,
    fut: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    match until {
        Some(d) => tokio::time::timeout_at(d, fut).await,
        None => Ok(fut.await),
    }
}

fn io_kind(e: &std::io::Error) -> String {
    format!("{:?}", e.kind())
}

#[derive(Debug, Default)]
struct Stats {
    exchanges: u64,
    requests: u64,
    bytes_in: u64,
    bytes_out: u64,
}

enum Outcome<I> {
    Ended(EndReason),
    Reset(I),
}

enum Flow {
    Next,
    End(EndReason),
    Reset,
    TakeOver(Box<ExchangeInput>),
}

enum ReadResult {
    Data,
    Eof,
    Timeout,
}

/// The client can no longer be answered.
struct Gone {
    /// Why, which ends the connection.
    end: EndReason,
    /// Until when, and how many bytes, may still be read.
    until: Instant,
    left: usize,
}

enum HeadEnd {
    Step(HeadStep),
    Eof,
    Timeout,
}

enum BodyEnd {
    Done,
    Failed,
    Eof,
    Timeout,
}

enum How {
    Handler,
    Given(Box<ResponsePlan>, PlanSource),
}

#[derive(Default)]
struct PostFlags {
    /// End instead of keeping alive (timeouts).
    force_close: Option<EndReason>,
    /// The request's framing is lost.
    framing_lost: bool,
    /// Read and discard a body of this framing before the next request.
    drain: Option<BodyFraming>,
    /// Drain before any `after`, closing ones included.
    drain_first: bool,
}

struct WriteOutcome {
    bytes: u64,
    first_byte_us: Option<u64>,
    last_byte_us: Option<u64>,
    error: Option<EndReason>,
}

struct Engine<'a, I> {
    io: I,
    buf: BytesMut,
    tmp: Vec<u8>,
    conn: &'a ConnInfo,
    policy: &'a ConnPolicy,
    handler: &'a dyn HttpHandler,
    env: &'a dyn Env,
    origin: Duration,
    /// When the connection was handed to the engine (tokio clock).
    accepted: Instant,
    shut: bool,
    /// The client closed its sending side (a read returned 0 or an error).
    peer_eof: bool,
    gone: Option<Gone>,
}

impl<I: Io> Engine<'_, I> {
    async fn run(mut self, stats: &mut Stats) -> Outcome<I> {
        let mut index = 0u64;
        let flow = loop {
            // Requests already buffered need no read, so each of them counts towards a yield.
            tokio::task::coop::consume_budget().await;
            match self.exchange(index, stats).await {
                Flow::Next => index = index.saturating_add(1),
                other => break other,
            }
        };
        let lost = self.gone.as_ref().map(|g| g.end.clone());
        match flow {
            Flow::Reset => Outcome::Reset(self.io),
            Flow::TakeOver(input) => {
                let leftover = self.buf.split().freeze();
                let handler = self.handler;
                let conn = self.conn;
                let stream = TakenStream {
                    io: Box::new(self.io),
                    leftover,
                };
                handler.take_over(conn, &input, stream).await;
                Outcome::Ended(EndReason::TakenOver)
            }
            Flow::End(reason) => {
                // What the client was lost to is why the connection ends.
                let reason = lost.unwrap_or(reason);
                if !matches!(
                    reason,
                    EndReason::SendTimeout | EndReason::WriteError { .. }
                ) {
                    self.shutdown().await;
                }
                Outcome::Ended(reason)
            }
            Flow::Next => Outcome::Ended(EndReason::ClientClosed),
        }
    }

    /// From now on nothing is answered; what was sent is still read, within the grace.
    fn lose(&mut self, end: EndReason) {
        if self.gone.is_none() {
            let l = &self.policy.limits;
            let now = Instant::now();
            let grace = Duration::from_millis(l.close_grace_ms);
            self.gone = Some(Gone {
                end,
                until: now.checked_add(grace).unwrap_or(now),
                left: l.close_grace_bytes,
            });
        }
    }

    fn now_us(&self) -> u64 {
        micros(self.env.monotonic().saturating_sub(self.origin))
    }

    fn emit(&self, event: HttpEvent) {
        self.handler.on_event(self.conn, &event);
    }

    fn emit_input(&self, index: u64, exchange: &Exchange) {
        if let Some(g) = &self.gone {
            self.emit(HttpEvent::Unanswered {
                index,
                cause: g.end.clone(),
            });
        }
        let head = match exchange {
            Exchange::Request(r) => Some(&r.head),
            Exchange::Unparseable(u) => u.partial.as_ref(),
        };
        let method = head.map(|h| h.method.as_slice()).unwrap_or_default();
        let credentials: Vec<HttpEvent> = head
            .map(authorizations)
            .unwrap_or_default()
            .iter()
            .filter_map(|a| {
                let credential = basic_credential(a).or_else(|| digest_credential(a, method));
                credential.map(|credential| HttpEvent::Credential {
                    index,
                    header: a.header,
                    proxy: a.proxy,
                    credential,
                })
            })
            .collect();
        let event = match exchange {
            Exchange::Request(r) => HttpEvent::RequestReceived {
                index,
                request: r.clone(),
            },
            Exchange::Unparseable(u) => HttpEvent::Unparseable {
                index,
                input: u.clone(),
            },
        };
        self.emit(event);
        for c in credentials {
            self.emit(c);
        }
    }

    async fn read_more(&mut self, until: Option<Instant>, stats: &mut Stats) -> ReadResult {
        if self.peer_eof {
            return ReadResult::Eof;
        }
        let mut until = until;
        let mut room = self.tmp.len();
        if let Some(g) = &self.gone {
            if g.left == 0 || overdue(Some(g.until)) {
                return ReadResult::Eof;
            }
            until = earliest(until, Some(g.until)).0;
            room = room.min(g.left);
        }
        loop {
            // A stream that is always ready never yields, and the connection's own timer is
            // only polled when it does.
            tokio::task::coop::consume_budget().await;
            let Some(into) = self.tmp.get_mut(..room) else {
                return ReadResult::Eof;
            };
            let r = match timeout_opt(until, self.io.read(into)).await {
                Ok(r) => r,
                // A departed client is waited for no longer than the grace.
                Err(_) if self.gone.is_some() => return ReadResult::Eof,
                Err(_) => return ReadResult::Timeout,
            };
            return match r {
                Ok(0) => {
                    self.peer_eof = true;
                    ReadResult::Eof
                }
                Ok(n) => {
                    let n = n.min(room);
                    self.buf
                        .extend_from_slice(self.tmp.get(..n).unwrap_or_default());
                    stats.bytes_in = stats.bytes_in.saturating_add(n as u64);
                    if let Some(g) = &mut self.gone {
                        g.left = g.left.saturating_sub(n);
                    }
                    ReadResult::Data
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    // A reset: everything that had arrived has been read before it.
                    self.peer_eof = true;
                    self.lose(EndReason::ReadError { kind: io_kind(&e) });
                    ReadResult::Eof
                }
            };
        }
    }

    async fn shutdown(&mut self) {
        if self.shut {
            return;
        }
        self.shut = true;
        let send = Duration::from_millis(self.policy.timeouts.send_ms);
        let _ = tokio::time::timeout(send, self.io.shutdown()).await;
    }

    /// One exchange: idle wait, head, body, response, after-response handling.
    async fn exchange(&mut self, index: u64, stats: &mut Stats) -> Flow {
        let p = self.policy;
        let last_allowed = p.max_requests.is_some_and(|m| index.saturating_add(1) >= m);
        let rule = p.timeouts.header.as_ref();
        let header_rate = p.timeouts.header_min_rate.as_ref();
        let wait_start = if index == 0 {
            self.accepted
        } else {
            Instant::now()
        };
        // The header timer may run while the engine still waits for the first byte.
        let early_start = match p.timeouts.header_start {
            HeaderTimerStart::FirstByte => None,
            HeaderTimerStart::Accept => (index == 0).then_some(wait_start),
            HeaderTimerStart::WaitStart => Some(wait_start),
        };

        let fresh = self.buf.is_empty();
        if fresh {
            let idle_rule = if index == 0 {
                p.timeouts.initial_idle.as_ref()
            } else {
                p.timeouts.keepalive_idle.as_ref()
            };
            let header_until = early_start.and_then(|s| phase_deadline(s, rule, header_rate, 0));
            let (until, header_first) = earliest(deadline(idle_rule), header_until);
            match self.read_more(until, stats).await {
                ReadResult::Data => {}
                ReadResult::Eof => return Flow::End(EndReason::ClientClosed),
                ReadResult::Timeout if header_first => {
                    let u = unparseable(
                        Bytes::new(),
                        UnparseableCause::Timeout { phase: Phase::Head },
                        vec![Anomaly::IncompleteAtTimeout { phase: Phase::Head }],
                        None,
                        p,
                    );
                    let ex = Exchange::Unparseable(Box::new(u));
                    let rule = header_timeout(p, &[]);
                    return self
                        .on_timeout(rule.as_deref(), Phase::Head, index, last_allowed, ex, stats)
                        .await;
                }
                ReadResult::Timeout => {
                    let u = unparseable(
                        Bytes::new(),
                        UnparseableCause::Timeout { phase: Phase::Idle },
                        vec![Anomaly::IncompleteAtTimeout { phase: Phase::Idle }],
                        None,
                        p,
                    );
                    let ex = Exchange::Unparseable(Box::new(u));
                    return self
                        .on_timeout(idle_rule, Phase::Idle, index, last_allowed, ex, stats)
                        .await;
                }
            }
        }

        let first_byte_us = self.now_us();
        let head_start = early_start.unwrap_or_else(Instant::now);
        let mut hs = HeadState::new();
        let pace = rule.map(|r| Pace::new(r.after_ms, header_rate));
        // What had arrived before the latest read, and where the last complete line ends: a
        // head that began with that read had nothing before it.
        let mut before_latest = if fresh { 0 } else { self.buf.len() };
        let mut last_line_end = line_end_after(&self.buf, 0, 0);
        let end = loop {
            let step = hs.step(&self.buf, p);
            if step != HeadStep::NeedMore {
                break HeadEnd::Step(step);
            }
            let mut until = None;
            if let Some(pace) = pace {
                let counted = head_counted(
                    self.buf.len(),
                    last_line_end,
                    before_latest,
                    pace.holds_back(),
                );
                // Checked between reads too: a read with data ready never reaches the timer.
                if self.gone.is_none()
                    && !pace.reads_past_deadline()
                    && overdue(head_start.checked_add(pace.deadline(counted)))
                {
                    break HeadEnd::Timeout;
                }
                let now = Instant::now().saturating_duration_since(head_start);
                until = head_start.checked_add(pace.wait_until(counted, now));
            }
            let had = self.buf.len();
            match self.read_more(until, stats).await {
                ReadResult::Data => {
                    before_latest = had;
                    last_line_end = line_end_after(&self.buf, had, last_line_end);
                    // A read that ran past the deadline: what it brought is too late, even
                    // when it completes the head.
                    if self.gone.is_none()
                        && let Some(pace) = pace
                        && pace.reads_past_deadline()
                    {
                        let counted = head_counted(
                            self.buf.len(),
                            last_line_end,
                            before_latest,
                            pace.holds_back(),
                        );
                        if head_start
                            .checked_add(pace.deadline(counted))
                            .is_some_and(|d| Instant::now() > d)
                        {
                            break HeadEnd::Timeout;
                        }
                    }
                }
                ReadResult::Eof => break HeadEnd::Eof,
                ReadResult::Timeout => break HeadEnd::Timeout,
            }
        };
        let mut early = std::mem::take(&mut hs.early);
        let fb = Some(first_byte_us);
        let lost = PostFlags {
            framing_lost: true,
            ..PostFlags::default()
        };
        match end {
            HeadEnd::Step(HeadStep::Complete { end, http09 }) => {
                self.request(
                    index,
                    last_allowed,
                    end,
                    http09,
                    early,
                    first_byte_us,
                    stats,
                )
                .await
            }
            HeadEnd::Step(HeadStep::Decided { end }) => {
                self.decided(index, last_allowed, end, early, first_byte_us, stats)
                    .await
            }
            HeadEnd::Step(HeadStep::NeedMore) => Flow::End(EndReason::ClientClosed),
            HeadEnd::Step(HeadStep::NonHttp) => {
                let raw = self.buf.split().freeze();
                let u = unparseable(raw, UnparseableCause::NonHttp, early, fb, p);
                let ex = Exchange::Unparseable(Box::new(u));
                self.answer(index, last_allowed, ex, How::Handler, lost, stats)
                    .await
            }
            HeadEnd::Step(HeadStep::Cutoff) => {
                let raw = self.buf.split().freeze();
                let u = unparseable(raw, UnparseableCause::InvalidMethodByte, early, fb, p);
                let ex = Exchange::Unparseable(Box::new(u));
                self.answer(index, last_allowed, ex, How::Handler, lost, stats)
                    .await
            }
            HeadEnd::Step(HeadStep::Limit(a)) => {
                let on_limit = match &a {
                    Anomaly::RequestLineTooLong { .. } => &p.on_limit.request_line,
                    Anomaly::HeaderLineTooLong { .. } => &p.on_limit.header_line,
                    Anomaly::TooManyHeaders { .. } => &p.on_limit.headers,
                    Anomaly::HeadTooLarge { .. } => &p.on_limit.head,
                    Anomaly::TooManyLeadingEmptyLines { .. } => &p.on_limit.leading_empty_lines,
                    _ => &OnLimit::Delegate,
                };
                let how = match on_limit {
                    OnLimit::Delegate => How::Handler,
                    OnLimit::Close => How::Given(
                        Box::new(ResponsePlan::silent(After::Close)),
                        PlanSource::Policy,
                    ),
                    OnLimit::Plan { plan } => {
                        How::Given(Box::new(plan.clone()), PlanSource::Policy)
                    }
                };
                early.push(a);
                let raw = self.buf.split().freeze();
                let u = unparseable(raw, UnparseableCause::Limit, early, fb, p);
                let ex = Exchange::Unparseable(Box::new(u));
                self.answer(index, last_allowed, ex, how, lost, stats).await
            }
            HeadEnd::Eof => {
                early.push(Anomaly::IncompleteAtEof { phase: Phase::Head });
                let raw = self.buf.split().freeze();
                let cause = UnparseableCause::Eof { phase: Phase::Head };
                let u = unparseable(raw, cause, early, fb, p);
                let ex = Exchange::Unparseable(Box::new(u));
                match p.eof.incomplete_head {
                    OnEof::Close => {
                        self.emit_input(index, &ex);
                        Flow::End(EndReason::Eof { phase: Phase::Head })
                    }
                    OnEof::Delegate => {
                        self.answer(index, last_allowed, ex, How::Handler, lost, stats)
                            .await
                    }
                }
            }
            HeadEnd::Timeout => {
                early.push(Anomaly::IncompleteAtTimeout { phase: Phase::Head });
                let raw = self.buf.split().freeze();
                let cause = UnparseableCause::Timeout { phase: Phase::Head };
                let rule = header_timeout(p, &raw);
                let u = unparseable(raw, cause, early, fb, p);
                let ex = Exchange::Unparseable(Box::new(u));
                self.on_timeout(rule.as_deref(), Phase::Head, index, last_allowed, ex, stats)
                    .await
            }
        }
    }

    /// A request answered on its version (`parse.version.answer_on_deciding_byte`): what
    /// has arrived of its head goes to the handler, no body is read and the framing is lost.
    async fn decided(
        &mut self,
        index: u64,
        last_allowed: bool,
        end: usize,
        early: Vec<Anomaly>,
        first_byte_us: u64,
        stats: &mut Stats,
    ) -> Flow {
        stats.requests = stats.requests.saturating_add(1);
        let raw = self.buf.split_to(end.min(self.buf.len())).freeze();
        let timing = RequestTiming {
            first_byte_us,
            head_done_us: self.now_us(),
            body_done_us: None,
        };
        let mut ph = parse_complete_head(raw, false, early, self.policy);
        if let Some(a) = leftover_anomaly(&self.buf) {
            ph.sink.push(a);
        }
        let request = Request {
            head: ph.head,
            body: unread_body(ph.framing),
            anomalies: ph.sink.finish(),
            timing,
            expect_continue: ph.expect_continue,
        };
        let flags = PostFlags {
            framing_lost: true,
            ..PostFlags::default()
        };
        let ex = Exchange::Request(Box::new(request));
        self.answer(index, last_allowed, ex, How::Handler, flags, stats)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn request(
        &mut self,
        index: u64,
        last_allowed: bool,
        end: usize,
        http09: bool,
        early: Vec<Anomaly>,
        first_byte_us: u64,
        stats: &mut Stats,
    ) -> Flow {
        let p = self.policy;
        stats.requests = stats.requests.saturating_add(1);
        let raw = self.buf.split_to(end.min(self.buf.len())).freeze();
        let head_done_us = self.now_us();
        let mut ph = parse_complete_head(raw, http09, early, p);
        let mut timing = RequestTiming {
            first_byte_us,
            head_done_us,
            body_done_us: None,
        };
        let framing = ph.framing;
        let wants_body = framing.has_body();

        if (wants_body || ph.expect_continue) && self.gone.is_none() {
            let info = BodyInfo {
                index,
                framing,
                expect_continue: ph.expect_continue,
            };
            let so_far = ph.sink.snapshot();
            let action = self
                .handler
                .before_body(self.conn, &ph.head, &so_far, &info)
                .await;
            let early = match action {
                BodyAction::Read { interim } => {
                    let ip = &p.interim;
                    let mut interim = if interim.is_empty()
                        && ph.expect_continue
                        && !ip.expect_continue.is_empty()
                        && (wants_body || !ip.only_with_body)
                        && ip
                            .min_version
                            .is_none_or(|min| ph.head.parsed_version.is_some_and(|v| v >= min))
                    {
                        ip.expect_continue.clone()
                    } else {
                        interim
                    };
                    if ph.expect_continue && wants_body && self.body_arrived(framing) {
                        interim.retain(|i| !is_continue(&i.payload));
                    }
                    if !interim.is_empty() {
                        let mut plan = ResponsePlan {
                            interim,
                            response: Payload::None,
                            ..ResponsePlan::default()
                        };
                        if last_allowed {
                            self.edit_interim(&mut plan);
                        }
                        let w = self.execute(&plan, stats).await;
                        self.emit(HttpEvent::InterimSent {
                            index,
                            bytes: w.bytes,
                            at_us: w.first_byte_us.unwrap_or_else(|| self.now_us()),
                            complete: w.error.is_none(),
                        });
                        // The body may be on its way all the same: it is read below.
                        if let Some(reason) = w.error {
                            self.lose(reason);
                        }
                    }
                    None
                }
                BodyAction::Respond { plan, drain_body } => Some((plan, drain_body, false)),
                BodyAction::RespondThenDrain { plan } => Some((plan, true, true)),
            };
            if let Some((plan, drain_body, drain_first)) = early {
                let mut body = RequestBody::empty(framing);
                body.complete = !wants_body;
                let request = Request {
                    head: ph.head,
                    body,
                    anomalies: ph.sink.finish(),
                    timing,
                    expect_continue: ph.expect_continue,
                };
                // Without draining, what follows the head is parsed as the next request.
                let flags = PostFlags {
                    force_close: None,
                    framing_lost: framing == BodyFraming::Invalid,
                    drain: (wants_body && drain_body).then_some(framing),
                    drain_first,
                };
                let ex = Exchange::Request(Box::new(request));
                let how = How::Given(Box::new(plan), PlanSource::BeforeBody);
                return self
                    .answer(index, last_allowed, ex, how, flags, stats)
                    .await;
            }
        }

        let mut reader = BodyReader::new(framing, &p.limits);
        let body_end = self.read_body(&mut reader, &mut ph.sink, stats).await;
        let (raw, complete) = match body_end {
            BodyEnd::Done => (self.split_consumed(reader.consumed()), true),
            BodyEnd::Failed => (self.split_consumed(reader.consumed()), false),
            BodyEnd::Eof => {
                ph.sink
                    .push(Anomaly::IncompleteAtEof { phase: Phase::Body });
                (self.buf.split().freeze(), false)
            }
            BodyEnd::Timeout => {
                ph.sink
                    .push(Anomaly::IncompleteAtTimeout { phase: Phase::Body });
                (self.buf.split().freeze(), false)
            }
        };
        let body = reader.finish(raw, complete, &mut ph.sink);
        if wants_body {
            timing.body_done_us = Some(self.now_us());
        }
        if let Some(a) = leftover_anomaly(&self.buf) {
            ph.sink.push(a);
        }
        let flags = PostFlags {
            framing_lost: framing == BodyFraming::Invalid || !complete,
            ..PostFlags::default()
        };
        // A complete request: has the client already closed its sending side?
        let half_closed = self.gone.is_none()
            && matches!(body_end, BodyEnd::Done | BodyEnd::Failed)
            && match p.half_close.detect_ms {
                Some(ms) => self.probe_eof(ms, stats).await,
                None => false,
            };
        let mut anomalies = ph.sink.finish();
        if half_closed && !anomalies.contains(&Anomaly::ClientHalfClosed) {
            anomalies.push(Anomaly::ClientHalfClosed);
        }
        let request = Request {
            head: ph.head,
            body,
            anomalies,
            timing,
            expect_continue: ph.expect_continue,
        };
        let ex = Exchange::Request(Box::new(request));
        if half_closed {
            match &p.half_close.on_request {
                OnHalfClose::Answer => {}
                OnHalfClose::Close => {
                    self.emit_input(index, &ex);
                    return Flow::End(EndReason::ClientClosed);
                }
                OnHalfClose::Plan { plan } => {
                    let how = How::Given(Box::new(plan.clone()), PlanSource::Policy);
                    return self
                        .answer(index, last_allowed, ex, how, flags, stats)
                        .await;
                }
            }
        }
        match body_end {
            BodyEnd::Eof => match p.eof.incomplete_body {
                OnEof::Close => {
                    self.emit_input(index, &ex);
                    Flow::End(EndReason::Eof { phase: Phase::Body })
                }
                OnEof::Delegate => {
                    self.answer(index, last_allowed, ex, How::Handler, flags, stats)
                        .await
                }
            },
            BodyEnd::Timeout => {
                let rule = p.timeouts.body.as_ref();
                self.on_timeout(rule, Phase::Body, index, last_allowed, ex, stats)
                    .await
            }
            BodyEnd::Done | BodyEnd::Failed => {
                self.answer(index, last_allowed, ex, How::Handler, flags, stats)
                    .await
            }
        }
    }

    /// Whether the body counts as having arrived with the head, so that no `100 Continue` is
    /// written (`continue_when_body_arrived`).
    fn body_arrived(&self, framing: BodyFraming) -> bool {
        match self.policy.continue_when_body_arrived {
            ContinueWhenBodyArrived::Send => false,
            ContinueWhenBodyArrived::SkipIfAny => !self.buf.is_empty(),
            ContinueWhenBodyArrived::SkipIfComplete => {
                let limits = &self.policy.limits;
                let mut sink = AnomalySink::new(limits.max_anomalies);
                matches!(
                    BodyReader::new(framing, limits).advance(&self.buf, &mut sink),
                    BodyProgress::Done
                )
            }
        }
    }

    fn split_consumed(&mut self, n: usize) -> Bytes {
        self.buf.split_to(n.min(self.buf.len())).freeze()
    }

    async fn read_body(
        &mut self,
        reader: &mut BodyReader,
        sink: &mut AnomalySink,
        stats: &mut Stats,
    ) -> BodyEnd {
        let rate = self.policy.timeouts.body_min_rate.as_ref();
        let pace = self
            .policy
            .timeouts
            .body
            .as_ref()
            .map(|r| Pace::new(r.after_ms, rate));
        let start = Instant::now();
        // Body bytes that came with the head count like those read now.
        let buffered = u64::try_from(self.buf.len()).unwrap_or(u64::MAX);
        let before = stats.bytes_in;
        let mut latest = false;
        loop {
            match reader.advance(&self.buf, sink) {
                BodyProgress::Done => return BodyEnd::Done,
                BodyProgress::Failed => return BodyEnd::Failed,
                BodyProgress::NeedMore => {}
            }
            let mut until = None;
            if let Some(pace) = pace {
                let new = stats.bytes_in.saturating_sub(before);
                let counted = buffered.saturating_add(new);
                let deadline = start.checked_add(pace.deadline(counted));
                let overrun = if pace.reads_past_deadline() {
                    // Only what a late read brought is judged: the wait runs on otherwise.
                    latest && deadline.is_some_and(|d| Instant::now() > d)
                } else {
                    new > 0 && overdue(deadline)
                };
                if self.gone.is_none() && overrun {
                    return BodyEnd::Timeout;
                }
                let now = Instant::now().saturating_duration_since(start);
                until = start.checked_add(pace.wait_until(counted, now));
            }
            match self.read_more(until, stats).await {
                ReadResult::Data => latest = true,
                ReadResult::Eof => return BodyEnd::Eof,
                ReadResult::Timeout => return BodyEnd::Timeout,
            }
        }
    }

    /// Looks for the client's end of stream for up to `ms` (0: only what has arrived). Data
    /// that arrives instead is kept for the next request and ends the wait.
    async fn probe_eof(&mut self, ms: u64, stats: &mut Stats) -> bool {
        if self.peer_eof {
            return true;
        }
        let until = Instant::now().checked_add(Duration::from_millis(ms));
        let r = match until {
            // A zero wait still polls the read once: tokio polls the future before the timer.
            Some(u) => tokio::time::timeout_at(u, self.io.read(&mut self.tmp)).await,
            None => Ok(self.io.read(&mut self.tmp).await),
        };
        match r {
            Ok(Ok(0)) => {
                self.peer_eof = true;
                true
            }
            Ok(Ok(n)) => {
                let n = n.min(self.tmp.len());
                self.buf
                    .extend_from_slice(self.tmp.get(..n).unwrap_or_default());
                stats.bytes_in = stats.bytes_in.saturating_add(n as u64);
                false
            }
            // A reset is reported once: it is kept here.
            Ok(Err(e)) => {
                self.peer_eof = true;
                self.lose(EndReason::ReadError { kind: io_kind(&e) });
                false
            }
            // Still open.
            Err(_) => false,
        }
    }

    async fn on_timeout(
        &mut self,
        rule: Option<&TimeoutRule>,
        phase: Phase,
        index: u64,
        last_allowed: bool,
        ex: Exchange,
        stats: &mut Stats,
    ) -> Flow {
        let reason = EndReason::Timeout { phase };
        let flags = PostFlags {
            force_close: Some(reason.clone()),
            ..PostFlags::default()
        };
        match rule.map(|r| &r.on_fire) {
            None | Some(OnTimeout::Close) => {
                // An idle timeout received nothing: the end reason says it all.
                if phase != Phase::Idle {
                    self.emit_input(index, &ex);
                }
                Flow::End(reason)
            }
            Some(OnTimeout::Delegate) => {
                self.answer(index, last_allowed, ex, How::Handler, flags, stats)
                    .await
            }
            Some(OnTimeout::Plan { plan }) => {
                let how = How::Given(Box::new(plan.clone()), PlanSource::Policy);
                self.answer(index, last_allowed, ex, how, flags, stats)
                    .await
            }
        }
    }

    /// The header edits of the last exchange on its interim responses, when the policy asks.
    fn edit_interim(&self, plan: &mut ResponsePlan) {
        let edits = &self.policy.last_request.edits;
        if self.policy.edit_interim_responses && !edits.is_empty() {
            for interim in &mut plan.interim {
                interim.payload = edit_response_head(&interim.payload, edits);
            }
        }
    }

    /// Emits the input event, obtains the plan, writes it and applies its `after`.
    async fn answer(
        &mut self,
        index: u64,
        last_allowed: bool,
        exchange: Exchange,
        how: How,
        flags: PostFlags,
        stats: &mut Stats,
    ) -> Flow {
        self.emit_input(index, &exchange);
        if self.gone.is_some() {
            return self.unanswered(index, flags, stats).await;
        }
        stats.exchanges = stats.exchanges.saturating_add(1);
        let input = ExchangeInput {
            index,
            last_allowed,
            exchange,
            peer_closed: self.peer_eof,
        };
        let (mut plan, source) = match how {
            How::Handler => (
                self.handler.respond(self.conn, &input).await,
                PlanSource::Handler,
            ),
            How::Given(plan, source) => (*plan, source),
        };
        if last_allowed {
            self.edit_interim(&mut plan);
            let rule = &self.policy.last_request;
            if !rule.edits.is_empty() {
                plan.response = edit_response_head(&plan.response, &rule.edits);
            }
            if plan.after == After::KeepAlive
                && let Some(a) = rule.after
            {
                plan.after = a;
            }
        }
        let w = self.execute(&plan, stats).await;
        self.emit(HttpEvent::ResponseSent {
            index,
            source,
            bytes: w.bytes,
            first_byte_us: w.first_byte_us,
            last_byte_us: w.last_byte_us,
            complete: w.error.is_none(),
            after: plan.after,
        });
        if let Some(reason) = w.error {
            self.lose(reason);
            return self.unanswered(index, flags, stats).await;
        }
        self.after(plan.after, input, flags, stats).await
    }

    /// What follows an exchange of a client that is gone: the body its answer did not wait
    /// for, then whatever else it had sent.
    async fn unanswered(&mut self, index: u64, flags: PostFlags, stats: &mut Stats) -> Flow {
        if let Some(framing) = flags.drain {
            let _ = self.drain(index, framing, stats).await;
        }
        Flow::Next
    }

    async fn after(
        &mut self,
        after: After,
        input: ExchangeInput,
        flags: PostFlags,
        stats: &mut Stats,
    ) -> Flow {
        let mut flags = flags;
        if flags.drain_first
            && !matches!(after, After::KeepAlive | After::TakeOver)
            && let Some(framing) = flags.drain.take()
        {
            // The plan's own end applies once the body is gone, however the drain ended.
            let _ = self.drain(input.index, framing, stats).await;
        }
        match after {
            After::KeepAlive => {
                if let Some(reason) = flags.force_close {
                    return Flow::End(reason);
                }
                if input.last_allowed {
                    return Flow::End(EndReason::MaxRequests);
                }
                let mut framing_lost = flags.framing_lost;
                if let Some(framing) = flags.drain {
                    match self.drain(input.index, framing, stats).await {
                        Ok(true) => {}
                        Ok(false) => framing_lost = true,
                        Err(reason) => return Flow::End(reason),
                    }
                }
                if framing_lost
                    && self.policy.leftover.after_framing_error == FramingErrorAction::Close
                {
                    return Flow::End(EndReason::FramingError);
                }
                if let Some(a) = leftover_anomaly(&self.buf) {
                    let action = match a {
                        Anomaly::PipelinedData { .. } => self.policy.leftover.pipelined,
                        _ => self.policy.leftover.garbage,
                    };
                    match action {
                        LeftoverAction::Process => {}
                        LeftoverAction::Discard => self.buf.clear(),
                        LeftoverAction::Close => return Flow::End(EndReason::Leftover),
                    }
                }
                Flow::Next
            }
            After::Close => {
                let l = &self.policy.linger;
                let unread = !self.buf.is_empty() || flags.framing_lost || flags.drain.is_some();
                let linger = match l.on_close {
                    LingerOnClose::Never => false,
                    LingerOnClose::WhenUnread => unread,
                    LingerOnClose::Always => true,
                };
                if linger {
                    let ms = l.close_linger_ms;
                    self.lingering_close(ms, stats).await;
                }
                Flow::End(EndReason::Plan { after })
            }
            After::Reset => Flow::Reset,
            After::HalfClose { linger_ms } => {
                self.shutdown().await;
                self.linger(linger_ms, stats).await;
                Flow::End(EndReason::Plan { after })
            }
            After::Hang { duration_ms } => {
                tokio::time::sleep(Duration::from_millis(duration_ms)).await;
                Flow::End(EndReason::Plan { after })
            }
            After::TakeOver => Flow::TakeOver(Box::new(input)),
        }
    }

    /// Reads and discards a body after an early response. `Ok(true)`: framing kept.
    async fn drain(
        &mut self,
        index: u64,
        framing: BodyFraming,
        stats: &mut Stats,
    ) -> Result<bool, EndReason> {
        let mut sink = AnomalySink::new(self.policy.limits.max_anomalies);
        let mut reader = BodyReader::new(framing, &self.policy.limits);
        let end = self.read_body(&mut reader, &mut sink, stats).await;
        let (raw, result) = match end {
            BodyEnd::Done => (self.split_consumed(reader.consumed()), Ok(true)),
            BodyEnd::Failed => (self.split_consumed(reader.consumed()), Ok(false)),
            BodyEnd::Eof => {
                sink.push(Anomaly::IncompleteAtEof { phase: Phase::Body });
                (
                    self.buf.split().freeze(),
                    Err(EndReason::Eof { phase: Phase::Body }),
                )
            }
            BodyEnd::Timeout => {
                sink.push(Anomaly::IncompleteAtTimeout { phase: Phase::Body });
                (
                    self.buf.split().freeze(),
                    Err(EndReason::Timeout { phase: Phase::Body }),
                )
            }
        };
        self.emit(HttpEvent::BodyDrained {
            index,
            raw: raw.into(),
            complete: matches!(result, Ok(true)),
            anomalies: sink.finish(),
        });
        result
    }

    /// The lingering close of `After::Close` (`linger.on_close`): reads and discards for up
    /// to `linger_ms`, with the FIN sent first or last as `linger.shutdown_first` says.
    async fn lingering_close(&mut self, linger_ms: u64, stats: &mut Stats) {
        let first = self.policy.linger.shutdown_first;
        if first {
            self.shutdown().await;
        }
        self.linger(linger_ms, stats).await;
        if !first {
            self.shutdown().await;
        }
    }

    async fn linger(&mut self, linger_ms: u64, stats: &mut Stats) {
        self.buf.clear();
        let l = &self.policy.linger;
        let until = in_ms(linger_ms);
        let idle = l.read_timeout_ms;
        let max_bytes = l.max_bytes;
        let mut discarded = 0u64;
        while !self.peer_eof {
            let step = match idle.and_then(in_ms) {
                Some(i) => earliest(until, Some(i)).0,
                None => until,
            };
            if overdue(until) {
                break;
            }
            tokio::task::coop::consume_budget().await;
            match timeout_opt(step, self.io.read(&mut self.tmp)).await {
                Ok(Ok(0)) => {
                    self.peer_eof = true;
                }
                Ok(Ok(n)) => {
                    discarded = discarded.saturating_add(n as u64);
                    stats.bytes_in = stats.bytes_in.saturating_add(n as u64);
                    if max_bytes.is_some_and(|m| discarded >= m) {
                        break;
                    }
                }
                _ => break,
            }
        }
        self.emit(HttpEvent::LingerDiscarded { bytes: discarded });
    }

    /// Writes every segment of `plan`, honouring its delays, each write bounded by `send_ms`.
    async fn execute(&mut self, plan: &ResponsePlan, stats: &mut Stats) -> WriteOutcome {
        let send = Duration::from_millis(self.policy.timeouts.send_ms);
        let segments = plan.segments();
        let mut out = WriteOutcome {
            bytes: 0,
            first_byte_us: None,
            last_byte_us: None,
            error: None,
        };
        for seg in &segments {
            if seg.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(seg.delay_ms)).await;
            }
            let mut rest: &[u8] = &seg.bytes;
            let until = Instant::now().checked_add(send);
            while !rest.is_empty() {
                // Lets the time limits and other tasks run however small the writes are.
                tokio::task::coop::consume_budget().await;
                match timeout_opt(until, self.io.write(rest)).await {
                    Err(_) => out.error = Some(EndReason::SendTimeout),
                    Ok(Err(e)) => out.error = Some(EndReason::WriteError { kind: io_kind(&e) }),
                    Ok(Ok(0)) => {
                        out.error = Some(EndReason::WriteError {
                            kind: "WriteZero".to_owned(),
                        })
                    }
                    Ok(Ok(n)) => {
                        let n = n.min(rest.len());
                        rest = rest.get(n..).unwrap_or_default();
                        out.bytes = out.bytes.saturating_add(n as u64);
                        stats.bytes_out = stats.bytes_out.saturating_add(n as u64);
                        let now = self.now_us();
                        out.first_byte_us.get_or_insert(now);
                        out.last_byte_us = Some(now);
                    }
                }
                if out.error.is_some() {
                    return out;
                }
            }
            match timeout_opt(until, self.io.flush()).await {
                Err(_) => out.error = Some(EndReason::SendTimeout),
                Ok(Err(e)) => out.error = Some(EndReason::WriteError { kind: io_kind(&e) }),
                Ok(Ok(())) => {}
            }
            if out.error.is_some() {
                return out;
            }
        }
        let trailing = plan.trailing_delay_ms();
        if trailing > 0 {
            tokio::time::sleep(Duration::from_millis(trailing)).await;
        }
        out
    }
}
