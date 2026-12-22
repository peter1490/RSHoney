//! HTTP/2 front-end: rsh-http2's engine with the session as its handler.
//!
//! * Requests without a body are answered once their header block is complete
//!   ([`H2Handler::handle`]).
//! * Requests with a body are handed over before it ([`H2Handler::stream_request`]):
//!   - uploads are checked on their head (`Runtime::check_head`, early answers as on
//!     HTTP/1), then their body is read as it arrives and recorded in bounded memory (the
//!     first `limits.max_request_body_bytes` kept for the request view), then answered;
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
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo};
use rsh_fingerprint::http2::{
    Http2ClientPreface, Http2Limits, Http2Priority, akamai_string, http2_fingerprint_from_bytes,
};
use rsh_http2::{
    ClientFingerprint, CloseReason, H2Event, H2Handler, H2Persona, H2Request, ResponsePlan,
    StreamingRequest,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::plan;
use super::session::{ExchangeIn, HeadReply, HttpSession, Reply};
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

/// Copies the first [`TAP_BYTES`] bytes read from the client.
struct Tap {
    inner: BoxedIo,
    state: Arc<Mutex<TapState>>,
}

impl AsyncRead for Tap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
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
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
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
}

impl H2Front {
    fn plan_of(&self, reply: Reply) -> ResponsePlan {
        match reply {
            Reply::Profile(p) => plan::to_h2(&p, self.max_frame),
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

    async fn upload(&self, stream: StreamingRequest) -> ResponsePlan {
        let StreamingRequest {
            request, mut body, ..
        } = stream;
        let key = u64::from(request.stream_id);
        let head = view::from_h2(&request, Bytes::new(), 0);
        let head_raw = view::h2_to_h1_bytes(&head);
        // The writer is dropped unused: an early answer goes through the plan, and the
        // unread body stays with the engine. Interim responses are not sent over HTTP/2.
        let mut early = ExchangeIn::new(key, &head, head_raw, true);
        // A request that streams has a body, none of which is held yet.
        early.cut = true;
        if let HeadReply::Early(p, _fate) = self.session.before_body(early).await {
            return plan::to_h2(&p, self.max_frame);
        }
        let media_type = request
            .field("content-type")
            .map(|v| String::from_utf8_lossy(v).into_owned());
        let keep = body.collect_limit();
        let streamed = self
            .session
            .stream_body(&mut body, keep, "http-request-body", media_type)
            .await;
        let v = view::from_h2(&request, streamed.kept.clone(), streamed.received);
        let raw = view::h2_to_h1_bytes(&v);
        let mut ex = ExchangeIn::new(key, &v, raw, true);
        ex.cut = v.body_length > u64::try_from(v.body.len()).unwrap_or(u64::MAX);
        ex.streamed_body = (!streamed.in_kept).then(|| Mutex::new(streamed.body));
        let reply = self.session.exchange(ex).await;
        self.plan_of(reply)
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
        let plan = self.plan_of(reply);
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
        let streamed = self
            .session
            .stream_body(&mut body, 0, "http2-connect-tunnel", None)
            .await;
        let complete = streamed.complete;
        self.session.tunnel_closed(key, &authority, streamed).await;
        if complete {
            // The client closed its side: close ours.
            let _ = writer.data(Bytes::new(), true).await;
        }
        ResponsePlan::NoResponse
    }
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
            let ex = ExchangeIn::new(u64::from(request.stream_id), &v, raw, true);
            // A request the persona's server push promised: the decoy's own, not the
            // client's (no request event, no detection or authentication path).
            if let Some(from) = request.meta.pushed_from {
                return match self.session.pushed(ex, from).await {
                    // No answer on the promised stream: the client's connection stays as it
                    // is (closing it, or a reset code, would be an answer of our own).
                    Reply::Close => ResponsePlan::NoResponse,
                    reply => self.plan_of(reply),
                };
            }
            let reply = self.session.exchange(ex).await;
            self.plan_of(reply)
        })
    }

    /// Every request with a body streams: uploads are recorded as they arrive, CONNECT
    /// opens a recorded tunnel.
    fn stream_request(&self, _conn: &ConnInfo, _request: &H2Request) -> bool {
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
    let handler = Arc::new(H2Front {
        session,
        max_frame: persona.data.max_frame_size,
        tap: tap.clone(),
    });
    let io = Tap {
        inner: io,
        state: tap,
    };
    let run = rsh_http2::serve_connection(io, conn, persona, handler, ctx.env.clone());
    tokio::select! {
        r = run => match r {
            Ok(summary) => SessionEnd::reason(close_reason(&summary.close)),
            Err(e) => {
                tracing::warn!(error = %e, "HTTP/2 engine refused its persona");
                SessionEnd::reason("engine_error")
            }
        },
        () = ctx.cancel.cancelled() => SessionEnd::reason("cancelled"),
    }
}
