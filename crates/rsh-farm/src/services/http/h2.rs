//! HTTP/2 front-end: rsh-http2's engine with the session as its handler.
//!
//! * Requests without a body are answered once their header block is complete
//!   ([`H2Handler::handle`]).
//! * A request that is never handed over is recorded all the same, unanswered, with what had
//!   arrived of it: its stream was reset or its connection ended first. So is an upload whose
//!   body cannot be completed (the client closed its side); neither is shown to the profile.
//! * A request the engine answers itself (a persona's `respond` reaction) is recorded from
//!   the fields it gives; one it resets or refuses for a violation or a limit is counted.
//! * A client that sends its requests and leaves at once resets the connection, and the
//!   decoy's next write fails: what the client had sent before is read and handled all the
//!   same, and what the engine writes from then on goes nowhere.
//! * Requests with a body are handed over before it ([`H2Handler::stream_request`]):
//!   - uploads are checked on their head (`Runtime::check_head`, early answers as on
//!     HTTP/1), then their body is read as it arrives and recorded in bounded memory (the
//!     first `limits.max_request_body_bytes` kept for the request view), then answered;
//!     interim (1xx) responses of the route go out on the request's writer;
//!   - `CONNECT` (extended CONNECT of RFC 8441 included) is answered from its head through
//!     the profile; a 2xx opens a tunnel that is never relayed anywhere: what the client
//!     sends into it is recorded until it ends the stream.
//! * The client's HTTP/2 fingerprint (Akamai format) is computed from the raw bytes of its
//!   side of the connection, from the client magic to the end of its first header block
//!   (rsh-fingerprint's `Http2ClientBytes`), read through a bounded tap on the stream; from
//!   the engine's parsed preface when the bytes do not parse (h2c upgrade, whose settings
//!   came in an HTTP/1 header).

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo};
use rsh_fingerprint::http2::{
    Http2ClientPreface, Http2Limits, Http2Priority, akamai_string, http2_fingerprint_from_bytes,
};
use rsh_http2::{
    AppliedReaction, ClientFingerprint, CloseReason, DecodedField, H2Event, H2Handler, H2Persona,
    H2Request, ResponsePlan, ResponseWriter, StreamMeta, StreamingRequest, Violation,
};
use rsh_profile::InterimResponse;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

use super::plan;
use super::session::{ExchangeIn, HeadReply, HttpSession, Reply, Unanswered, declares_body};
use super::view;
use crate::services::{SessionCtx, SessionEnd};

/// Most client bytes the fingerprint tap keeps (twice rsh-fingerprint's default limit on
/// the first header block, for the preface and frames before it).
const TAP_BYTES: usize = 128 * 1024;

/// Close reason label for an HTTP/2 end.
pub fn close_reason(c: &CloseReason) -> &'static str {
    match c {
        CloseReason::PeerClosed => "client_closed",
        CloseReason::IoError { .. } => "io_error",
        CloseReason::WriteTimeout => "send_timeout",
        CloseReason::Violation { .. } => "protocol_violation",
        CloseReason::Handler => "closed",
        CloseReason::ClientGoaway => "client_goaway",
        CloseReason::Http1Rejected => "http1_rejected",
    }
}

/// The Akamai-format fingerprint of an HTTP/2 client, from the engine's parsed preface.
pub fn akamai(fp: &ClientFingerprint) -> String {
    let preface = Http2ClientPreface {
        settings: fp.settings.iter().map(|s| (s.id.0, s.value)).collect(),
        window_update: fp.window_update,
        priorities: fp
            .priorities
            .iter()
            .map(|p| Http2Priority {
                stream_id: p.stream_id,
                exclusive: p.spec.exclusive,
                depends_on: p.spec.dependency,
                weight: p.spec.weight,
            })
            .collect(),
        pseudo_headers: fp.pseudo_order.clone(),
    };
    akamai_string(&preface)
}

/// The first bytes the client sent, for its fingerprint.
#[derive(Debug, Default)]
struct TapState {
    bytes: Vec<u8>,
    /// Still copying (until the fingerprint is taken or the cap is reached).
    open: bool,
}

/// Copies the first [`TAP_BYTES`] bytes read from the client, tells when the client closed
/// its side, and keeps the engine reading when a write finds the client gone.
struct Tap {
    inner: BoxedIo,
    state: Arc<Mutex<TapState>>,
    eof: CancellationToken,
    /// A write found the client gone. The engine stops at a failed write, with what the
    /// client sent before it left still unread: from here writes are taken and dropped.
    gone: Arc<AtomicBool>,
}

impl Tap {
    /// `result` of a write, or `done` when it says that the client is gone.
    fn unless_gone<T>(
        &self,
        result: Poll<std::io::Result<T>>,
        done: T,
    ) -> Poll<std::io::Result<T>> {
        match result {
            Poll::Ready(Err(e)) if client_gone(&e) => {
                self.gone.store(true, Ordering::Release);
                Poll::Ready(Ok(done))
            }
            other => other,
        }
    }
}

/// Whether a failed write says that nobody is there to be answered any more. Every other
/// failure ends the connection as the engine decides.
fn client_gone(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
    )
}

impl AsyncRead for Tap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let room = buf.remaining();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            if room > 0 && buf.filled().len() == before {
                self.eof.cancel();
            }
            let mut st = self.state.lock();
            if st.open {
                let new = buf.filled().get(before..).unwrap_or_default();
                let room = TAP_BYTES.saturating_sub(st.bytes.len());
                let take = room.min(new.len());
                st.bytes
                    .extend_from_slice(new.get(..take).unwrap_or_default());
                if st.bytes.len() >= TAP_BYTES {
                    st.open = false;
                }
            }
        }
        r
    }
}

impl AsyncWrite for Tap {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.gone.load(Ordering::Acquire) {
            return Poll::Ready(Ok(buf.len()));
        }
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.unless_gone(r, buf.len())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.gone.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        let r = Pin::new(&mut self.inner).poll_flush(cx);
        self.unless_gone(r, ())
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.gone.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        let r = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.unless_gone(r, ())
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let all = bufs.iter().fold(0usize, |n, b| n.saturating_add(b.len()));
        if self.gone.load(Ordering::Acquire) {
            return Poll::Ready(Ok(all));
        }
        let r = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.unless_gone(r, all)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

struct H2Front {
    session: Arc<HttpSession>,
    /// The persona's `data.max_frame_size`.
    max_frame: u32,
    tap: Arc<Mutex<TapState>>,
    /// The client closed its side.
    eof: CancellationToken,
}

impl H2Front {
    fn plan_of(&self, reply: Reply, head: bool) -> ResponsePlan {
        match reply {
            Reply::Profile(p) => plan::to_h2(&p, self.max_frame, head),
            Reply::Twin(a) => plan::twin_to_h2(&a),
            Reply::Close => ResponsePlan::Close { delay_ms: 0 },
        }
    }

    /// The fingerprint from the raw client bytes; the engine's parsed preface otherwise.
    fn fingerprint(&self, fp: &ClientFingerprint) -> String {
        let bytes = {
            let mut st = self.tap.lock();
            st.open = false;
            std::mem::take(&mut st.bytes)
        };
        if !fp.settings_via_upgrade
            && let Ok(f) = http2_fingerprint_from_bytes(&bytes, &Http2Limits::default())
            && let Some(s) = f.raw_string
        {
            return s;
        }
        akamai(fp)
    }

    /// A request the engine answered itself (the persona's `respond` reaction to a malformed
    /// request) and never hands over: recorded from its fields, as a request the connection
    /// policy answers over HTTP/1.1 is. The engine gives no body.
    fn refused(&self, stream_id: u32, violation: Violation, status: u16, fields: &[DecodedField]) {
        let mut v = view::from_h2_request(&H2Request {
            stream_id,
            fields: fields.to_vec(),
            body: Bytes::new(),
            trailers: Vec::new(),
            meta: StreamMeta::default(),
            anomalies: vec![violation],
        });
        let raw = view::h2_to_h1_bytes(&v);
        // `authorization ` holds a password as well: read the names as the HTTP/1.1 parser
        // does. What was sent stays in `raw`.
        for (name, _) in &mut v.headers {
            *name = name.slice_ref(name.trim_ascii());
        }
        self.session.unanswered(Unanswered {
            key: u64::from(stream_id),
            raw,
            cut: declares_body(&v),
            view: v,
            head_raw: None,
            h2: true,
            cause: "policy",
            answered: true,
            status: Some(status),
            counted: false,
            judged: false,
            credentials: Vec::new(),
            body: None,
            trailers: Vec::new(),
            trailers_omitted: 0,
        });
    }

    /// Writes `interim` on the request's writer, each after its pause.
    async fn write_interim(writer: &ResponseWriter, interim: &[InterimResponse]) {
        for (pause, status, fields) in plan::interim_h2(interim) {
            if !pause.is_zero() {
                tokio::time::sleep(pause).await;
            }
            if writer.headers(status, fields, false).is_err() {
                break;
            }
        }
    }

    /// The engine plan of `reply` for a request with a writer: the answer's interim
    /// responses first, the answer after what remains of its delay.
    async fn answer(&self, reply: Reply, writer: &ResponseWriter, head: bool) -> ResponsePlan {
        let Reply::Profile(mut p) = reply else {
            return self.plan_of(reply, head);
        };
        if !p.interim.is_empty() {
            Self::write_interim(writer, &p.interim).await;
            p.delay = p.delay_after_interim();
            p.interim.clear();
        }
        plan::to_h2(&p, self.max_frame, head)
    }

    async fn upload(&self, stream: StreamingRequest) -> ResponsePlan {
        let StreamingRequest {
            request,
            mut body,
            writer,
        } = stream;
        let key = u64::from(request.stream_id);
        let is_head = is_head(&request);
        // Records the request if this future is dropped before handing it over.
        let mut guard = self.session.upload_guard(key);
        let head = view::from_h2(&request, Bytes::new(), 0);
        let head_raw = view::h2_to_h1_bytes(&head);
        let mut early = ExchangeIn::new(key, &head, head_raw, true);
        // A request that streams has a body, none of which is held yet.
        early.cut = true;
        match self.session.before_body(early).await {
            // The unread body stays with the engine.
            HeadReply::Early(p, _fate) => {
                guard.disarm();
                return self.answer(Reply::Profile(p), &writer, is_head).await;
            }
            HeadReply::Read(interim) => Self::write_interim(&writer, &interim).await,
        }
        let media_type = request
            .field("content-type")
            .map(|v| String::from_utf8_lossy(v).into_owned());
        let keep = body.collect_limit();
        self.session
            .stream_body(
                &mut body,
                &mut guard.collected,
                keep,
                "http-request-body",
                media_type,
                &self.eof,
            )
            .await;
        if !guard.collected.complete() {
            // The rest cannot come: nothing is asked about a request that never became
            // whole (the guard records it).
            if self.eof.is_cancelled() {
                guard.cause = Some("client_closed");
            }
            return ResponsePlan::NoResponse;
        }
        // What the body is charged stays charged until the request is handed over.
        let _held = guard.collected.take_held();
        let streamed = std::mem::take(&mut guard.collected).finish(self.session.body_threshold());
        // The exchange records it from here: nothing is awaited in between.
        guard.disarm();
        let v = view::from_h2(&request, streamed.kept.clone(), streamed.received);
        let raw = view::h2_to_h1_bytes(&v);
        let mut ex = ExchangeIn::new(key, &v, raw, true);
        ex.cut = v.body_length > u64::try_from(v.body.len()).unwrap_or(u64::MAX);
        ex.trailers = streamed.trailers;
        ex.trailers_omitted = streamed.trailers_omitted;
        ex.streamed_body = (!streamed.in_kept).then(|| Mutex::new(streamed.body));
        let reply = self.session.exchange(ex).await;
        self.answer(reply, &writer, is_head).await
    }

    async fn tunnel(&self, stream: StreamingRequest) -> ResponsePlan {
        let StreamingRequest {
            request,
            mut body,
            writer,
        } = stream;
        let key = u64::from(request.stream_id);
        let v = view::from_h2(&request, Bytes::new(), 0);
        let raw = view::h2_to_h1_bytes(&v);
        let mut ex = ExchangeIn::new(key, &v, raw, true);
        // Nothing is read before the answer: the tunnel's bytes are recorded below.
        ex.streamed_body = Some(Mutex::default());
        let reply = self.session.exchange(ex).await;
        let plan = self.answer(reply, &writer, false).await;
        let r = match plan {
            ResponsePlan::Respond(r) if (200..300).contains(&r.status) => r,
            // Refused (or no answer): the engine sends the plan and ends the stream.
            other => return other,
        };
        if r.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(r.delay_ms)).await;
        }
        if writer.headers(r.status, r.headers, false).is_err() {
            return ResponsePlan::NoResponse;
        }
        if !r.body.is_empty() && writer.data(r.body, false).await.is_err() {
            return ResponsePlan::NoResponse;
        }
        let authority = request.field(":authority").cloned().unwrap_or_default();
        let mut tunnel = self.session.tunnel_guard(key, &authority);
        self.session
            .stream_body(
                &mut body,
                &mut tunnel.collected,
                0,
                "http2-connect-tunnel",
                None,
                &self.eof,
            )
            .await;
        let streamed = std::mem::take(&mut tunnel.collected).finish(self.session.body_threshold());
        tunnel.disarm();
        let complete = streamed.complete;
        self.session.tunnel_closed(key, &authority, streamed).await;
        if complete {
            // The client closed its side: close ours.
            let _ = writer.data(Bytes::new(), true).await;
        }
        ResponsePlan::NoResponse
    }
}

fn is_head(request: &H2Request) -> bool {
    request
        .field(":method")
        .is_some_and(|m| m.as_ref() == b"HEAD")
}

impl H2Handler for H2Front {
    fn handle<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        request: H2Request,
    ) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async move {
            let v = view::from_h2_request(&request);
            let raw = view::h2_to_h1_bytes(&v);
            let mut ex = ExchangeIn::new(u64::from(request.stream_id), &v, raw, true);
            // The engine takes only a plan for it, which has no interim responses.
            ex.interim_writable = false;
            let is_head = is_head(&request);
            // A request the persona's server push promised: the decoy's own, not the
            // client's (no request event, no detection or authentication path).
            if let Some(from) = request.meta.pushed_from {
                return match self.session.pushed(ex, from).await {
                    // No answer on the promised stream: the client's connection stays as it
                    // is (closing it, or a reset code, would be an answer of our own).
                    Reply::Close => ResponsePlan::NoResponse,
                    reply => self.plan_of(reply, is_head),
                };
            }
            self.session.h2_request();
            let reply = self.session.exchange(ex).await;
            self.plan_of(reply, is_head)
        })
    }

    /// Every request with a body streams: uploads are recorded as they arrive, CONNECT
    /// opens a recorded tunnel.
    fn stream_request(&self, _conn: &ConnInfo, request: &H2Request) -> bool {
        // Kept from now: the stream may end before the handler is first polled.
        self.session.announce(
            u64::from(request.stream_id),
            view::from_h2(request, Bytes::new(), 0),
        );
        true
    }

    fn handle_stream<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        stream: StreamingRequest,
    ) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async move {
            let connect = stream
                .request
                .field(":method")
                .is_some_and(|m| m.eq_ignore_ascii_case(b"CONNECT"));
            if connect {
                self.tunnel(stream).await
            } else {
                self.upload(stream).await
            }
        })
    }

    fn on_event(&self, _conn: &ConnInfo, event: &H2Event) {
        match event {
            H2Event::ClientFingerprint(fp) => {
                let s = self.fingerprint(fp);
                self.session.set_h2_fingerprint(s);
            }
            H2Event::Credential {
                stream_id,
                credential,
            } => {
                self.session
                    .engine_credential(u64::from(*stream_id), credential.clone());
            }
            H2Event::StreamReset { stream_id, .. } => {
                self.session.h2_reset(u64::from(*stream_id));
            }
            H2Event::RequestRefused {
                stream_id,
                violation,
                status,
                fields,
            } => self.refused(*stream_id, *violation, *status, fields),
            H2Event::Anomaly {
                violation,
                stream_id: Some(stream_id),
                reaction,
                ..
            } => {
                if matches!(reaction, AppliedReaction::RstStream { .. }) {
                    self.session.h2_violation(u64::from(*stream_id));
                }
                // An answered one is a `RequestRefused` of its own.
                if matches!(
                    reaction,
                    AppliedReaction::RstStream { .. }
                        | AppliedReaction::Goaway { .. }
                        | AppliedReaction::Close
                ) {
                    self.session.h2_stream_cost(*violation);
                }
            }
            H2Event::AnomaliesSuppressed { violation, count } => {
                self.session.h2_suppressed(*violation, *count);
            }
            _ => {}
        }
    }
}

/// Serves an HTTP/2 connection until it ends or `ctx.cancel` fires.
pub async fn serve(
    io: BoxedIo,
    conn: ConnInfo,
    persona: Arc<H2Persona>,
    session: Arc<HttpSession>,
    ctx: &SessionCtx,
) -> SessionEnd {
    let tap = Arc::new(Mutex::new(TapState {
        bytes: Vec::new(),
        open: true,
    }));
    let eof = CancellationToken::new();
    let handler = Arc::new(H2Front {
        session: session.clone(),
        max_frame: persona.data.max_frame_size,
        tap: tap.clone(),
        eof: eof.clone(),
    });
    let gone = Arc::new(AtomicBool::new(false));
    let io = Tap {
        inner: io,
        state: tap,
        eof,
        gone: gone.clone(),
    };
    let run = rsh_http2::serve_connection(io, conn, persona, handler, ctx.env.clone());
    // Each branch drops the engine, and with it every handler, before it is run.
    let (reason, requests) = tokio::select! {
        r = run => match r {
            Ok(summary) => (close_reason(&summary.close), Some(summary.requests)),
            Err(e) => {
                tracing::warn!(error = %e, "HTTP/2 engine refused its persona");
                ("engine_error", None)
            }
        },
        () = ctx.cancel.cancelled() => ("cancelled", None),
    };
    // The engine reached the end of what the client had sent, but the connection had broken.
    let reason = match reason {
        "client_closed" if gone.load(Ordering::Acquire) => "io_error",
        other => other,
    };
    session.h2_closed(reason, requests);
    SessionEnd::reason(reason)
}
