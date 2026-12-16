//! The connection engine: reads exchanges, asks the handler, writes plans byte for byte.
//!
//! Waiting (timeouts, plan delays) uses the tokio clock, so tests can pause and advance it;
//! timestamps in events come from [`rsh_base::Env::monotonic`].

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rsh_base::{ConnInfo, Env, Io};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::anomaly::{Anomaly, AnomalySink, Phase};
use crate::auth::{authorizations, basic_credential};
use crate::body::{BodyFraming, BodyProgress, BodyReader, RequestBody};
use crate::event::{EndReason, HttpEvent, HttpSummary, PlanSource};
use crate::exchange::{
    Exchange, ExchangeInput, HeadState, HeadStep, Request, RequestTiming, UnparseableCause,
    leftover_anomaly, parse_complete_head, unparseable,
};
use crate::handler::{BodyAction, BodyInfo, HttpHandler, TakenStream};
use crate::plan::{After, Payload, ResponsePlan};
use crate::policy::{
    ConnPolicy, FramingErrorAction, LeftoverAction, OnEof, OnTimeout, PolicyError, TimeoutRule,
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
        shut: false,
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
    Error(std::io::Error),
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
    shut: bool,
}

impl<I: Io> Engine<'_, I> {
    async fn run(mut self, stats: &mut Stats) -> Outcome<I> {
        let mut index = 0u64;
        let flow = loop {
            match self.exchange(index, stats).await {
                Flow::Next => index = index.saturating_add(1),
                other => break other,
            }
        };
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

    fn now_us(&self) -> u64 {
        micros(self.env.monotonic().saturating_sub(self.origin))
    }

    fn emit(&self, event: HttpEvent) {
        self.handler.on_event(self.conn, &event);
    }

    fn emit_input(&self, index: u64, exchange: &Exchange) {
        let head = match exchange {
            Exchange::Request(r) => Some(&r.head),
            Exchange::Unparseable(u) => u.partial.as_ref(),
        };
        let credentials: Vec<HttpEvent> = head
            .map(authorizations)
            .unwrap_or_default()
            .iter()
            .filter_map(|a| {
                basic_credential(a).map(|credential| HttpEvent::Credential {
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
        loop {
            let r = match timeout_opt(until, self.io.read(&mut self.tmp)).await {
                Ok(r) => r,
                Err(_) => return ReadResult::Timeout,
            };
            return match r {
                Ok(0) => ReadResult::Eof,
                Ok(n) => {
                    let n = n.min(self.tmp.len());
                    self.buf
                        .extend_from_slice(self.tmp.get(..n).unwrap_or_default());
                    stats.bytes_in = stats.bytes_in.saturating_add(n as u64);
                    ReadResult::Data
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => ReadResult::Error(e),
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

        if self.buf.is_empty() {
            let rule = if index == 0 {
                p.timeouts.initial_idle.as_ref()
            } else {
                p.timeouts.keepalive_idle.as_ref()
            };
            match self.read_more(deadline(rule), stats).await {
                ReadResult::Data => {}
                ReadResult::Eof => return Flow::End(EndReason::ClientClosed),
                ReadResult::Error(e) => {
                    return Flow::End(EndReason::ReadError { kind: io_kind(&e) });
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
                        .on_timeout(rule, Phase::Idle, index, last_allowed, ex, stats)
                        .await;
                }
            }
        }

        let first_byte_us = self.now_us();
        let rule = p.timeouts.header.as_ref();
        let until = deadline(rule);
        let mut hs = HeadState::new();
        let end = loop {
            let step = hs.step(&self.buf, p);
            if step != HeadStep::NeedMore {
                break HeadEnd::Step(step);
            }
            match self.read_more(until, stats).await {
                ReadResult::Data => {}
                ReadResult::Eof => break HeadEnd::Eof,
                ReadResult::Timeout => break HeadEnd::Timeout,
                ReadResult::Error(e) => {
                    return Flow::End(EndReason::ReadError { kind: io_kind(&e) });
                }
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
                early.push(a);
                let raw = self.buf.split().freeze();
                let u = unparseable(raw, UnparseableCause::Limit, early, fb, p);
                let ex = Exchange::Unparseable(Box::new(u));
                self.answer(index, last_allowed, ex, How::Handler, lost, stats)
                    .await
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
                let u = unparseable(raw, cause, early, fb, p);
                let ex = Exchange::Unparseable(Box::new(u));
                self.on_timeout(rule, Phase::Head, index, last_allowed, ex, stats)
                    .await
            }
        }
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

        if wants_body || ph.expect_continue {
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
                    if !interim.is_empty() {
                        let plan = ResponsePlan {
                            interim,
                            response: Payload::None,
                            ..ResponsePlan::default()
                        };
                        let w = self.execute(&plan, stats).await;
                        self.emit(HttpEvent::InterimSent {
                            index,
                            bytes: w.bytes,
                            at_us: w.first_byte_us.unwrap_or_else(|| self.now_us()),
                            complete: w.error.is_none(),
                        });
                        if let Some(reason) = w.error {
                            return Flow::End(reason);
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
        let body_end = match self.read_body(&mut reader, &mut ph.sink, stats).await {
            Ok(e) => e,
            Err(e) => return Flow::End(EndReason::ReadError { kind: io_kind(&e) }),
        };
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
        let request = Request {
            head: ph.head,
            body,
            anomalies: ph.sink.finish(),
            timing,
            expect_continue: ph.expect_continue,
        };
        let ex = Exchange::Request(Box::new(request));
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

    fn split_consumed(&mut self, n: usize) -> Bytes {
        self.buf.split_to(n.min(self.buf.len())).freeze()
    }

    async fn read_body(
        &mut self,
        reader: &mut BodyReader,
        sink: &mut AnomalySink,
        stats: &mut Stats,
    ) -> Result<BodyEnd, std::io::Error> {
        let until = deadline(self.policy.timeouts.body.as_ref());
        loop {
            match reader.advance(&self.buf, sink) {
                BodyProgress::Done => return Ok(BodyEnd::Done),
                BodyProgress::Failed => return Ok(BodyEnd::Failed),
                BodyProgress::NeedMore => {}
            }
            match self.read_more(until, stats).await {
                ReadResult::Data => {}
                ReadResult::Eof => return Ok(BodyEnd::Eof),
                ReadResult::Timeout => return Ok(BodyEnd::Timeout),
                ReadResult::Error(e) => return Err(e),
            }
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
        stats.exchanges = stats.exchanges.saturating_add(1);
        let input = ExchangeInput {
            index,
            last_allowed,
            exchange,
        };
        let (plan, source) = match how {
            How::Handler => (
                self.handler.respond(self.conn, &input).await,
                PlanSource::Handler,
            ),
            How::Given(plan, source) => (*plan, source),
        };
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
            return Flow::End(reason);
        }
        self.after(plan.after, input, flags, stats).await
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
            After::Close => Flow::End(EndReason::Plan { after }),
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
        let end = match self.read_body(&mut reader, &mut sink, stats).await {
            Ok(e) => e,
            Err(e) => return Err(EndReason::ReadError { kind: io_kind(&e) }),
        };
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

    async fn linger(&mut self, linger_ms: u64, stats: &mut Stats) {
        self.buf.clear();
        let until = in_ms(linger_ms);
        let mut discarded = 0u64;
        loop {
            match timeout_opt(until, self.io.read(&mut self.tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    discarded = discarded.saturating_add(n as u64);
                    stats.bytes_in = stats.bytes_in.saturating_add(n as u64);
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
