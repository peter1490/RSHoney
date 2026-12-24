//! HTTP/1 front-end: rsh-http's engine with the session as its handler, answering on the
//! head when the profile's route says so (`before_body`).

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use rsh_base::{BoxedIo, ConnInfo};
use rsh_http::{
    Anomaly, BodyAction, BodyInfo, ConnPolicy, EndReason, Exchange, ExchangeInput, HttpEvent,
    HttpHandler, Request, RequestHead, ResponsePlan, UnparseableCause,
};
use rsh_profile::HttpRequestView;
use rsh_profile::spec::BodyFate;

use super::plan;
use super::session::{ExchangeIn, HeadReply, HttpSession, Reply, Unanswered};
use super::view;
use crate::services::{SessionCtx, SessionEnd};

/// Close reason label for an HTTP/1 end.
pub fn end_reason(end: &EndReason) -> &'static str {
    match end {
        EndReason::ClientClosed => "client_closed",
        EndReason::Plan { after } => match after {
            rsh_http::After::Reset => "reset",
            rsh_http::After::Hang { .. } => "hang",
            rsh_http::After::HalfClose { .. } => "half_close",
            _ => "closed",
        },
        EndReason::TakenOver => "taken_over",
        EndReason::MaxRequests => "max_requests",
        EndReason::Timeout { .. } => "timeout",
        EndReason::Eof { .. } => "eof",
        EndReason::FramingError => "framing_error",
        EndReason::Leftover => "leftover",
        EndReason::SendTimeout => "send_timeout",
        EndReason::ReadError { .. } => "read_error",
        EndReason::WriteError { .. } => "write_error",
        EndReason::MaxDuration => "max_duration",
    }
}

/// The request's bytes as they arrived (head then body).
fn raw_request(r: &Request) -> Bytes {
    let head = r.head.raw.as_slice();
    let body = r.body.raw.as_slice();
    let mut out = BytesMut::with_capacity(head.len().saturating_add(body.len()));
    out.extend_from_slice(head);
    out.extend_from_slice(body);
    out.freeze()
}

/// A request the handler has not been asked about: its event is this front's to hand over.
fn never_asked(
    key: u64,
    view: HttpRequestView,
    raw: Bytes,
    head_raw: Option<Bytes>,
    cut: bool,
) -> Unanswered {
    Unanswered {
        key,
        view,
        raw,
        head_raw,
        h2: false,
        cut,
        cause: "cancelled",
        answered: false,
        status: None,
        counted: false,
        judged: false,
        credentials: Vec::new(),
        body: None,
        trailers: Vec::new(),
        trailers_omitted: 0,
    }
}

/// What the engine announced and nothing has recorded yet.
#[derive(Default)]
struct Open {
    /// The request the engine says will not be answered: its index and why.
    gone: Option<(u64, &'static str)>,
    /// The request the handler has not been asked about: a head whose body is still being
    /// read, or an input the policy deals with by itself.
    waiting: Option<Unanswered>,
    /// The request answered on its head, whose event is handed over already.
    early: Option<u64>,
}

struct H1Front {
    session: Arc<HttpSession>,
    open: parking_lot::Mutex<Open>,
}

impl H1Front {
    /// Records `request`, which nothing will be asked about. An input with no byte (an idle
    /// connection the policy answers) is none.
    fn record(&self, request: Unanswered) {
        if !request.raw.is_empty() {
            self.session.unanswered(request);
        }
    }

    /// The engine announced an input: it waits for the handler, unless it is not to be
    /// answered.
    fn announced(&self, mut request: Unanswered) {
        let ready = {
            let mut open = self.open.lock();
            if open.early == Some(request.key) {
                return;
            }
            let gone = open.gone.take().filter(|(i, _)| *i == request.key);
            let other = open.waiting.take().filter(|w| w.key != request.key);
            match gone {
                Some((_, cause)) => {
                    request.cause = cause;
                    [other, Some(request)]
                }
                None => {
                    open.waiting = Some(request);
                    [other, None]
                }
            }
        };
        ready.into_iter().flatten().for_each(|r| self.record(r));
    }

    /// The request of `index`, if it was waiting.
    fn claim(&self, index: u64) -> Option<Unanswered> {
        let mut open = self.open.lock();
        if open.waiting.as_ref().is_some_and(|w| w.key == index) {
            open.waiting.take()
        } else {
            None
        }
    }

    /// The connection ended for `cause`: what still waits is recorded.
    fn close(&self, cause: &'static str) {
        let waiting = self.open.lock().waiting.take();
        if let Some(mut request) = waiting {
            request.cause = cause;
            self.record(request);
        }
    }
}

#[async_trait::async_trait]
impl HttpHandler for H1Front {
    async fn respond(&self, _conn: &ConnInfo, input: &ExchangeInput) -> ResponsePlan {
        // The session records it from here.
        drop(self.claim(input.index));
        let (v, raw, head_raw, head_request, cut) = match &input.exchange {
            Exchange::Request(r) => (
                view::from_h1(r),
                raw_request(r),
                Some(r.head.raw.bytes().clone()),
                r.head.method.as_slice().eq_ignore_ascii_case(b"HEAD"),
                !r.body.complete,
            ),
            Exchange::Unparseable(u) => (
                view::from_unparseable(u),
                u.raw.bytes().clone(),
                None,
                false,
                u.cause == UnparseableCause::Limit,
            ),
        };
        let reply = self
            .session
            .exchange(ExchangeIn {
                key: input.index,
                view: &v,
                raw,
                head_raw,
                h2: false,
                head_request,
                streamed_body: None,
                cut,
                trailers: Vec::new(),
                trailers_omitted: 0,
                interim_writable: true,
                done: Default::default(),
            })
            .await;
        match reply {
            Reply::Profile(p) => plan::to_h1(&p),
            Reply::Twin(a) => plan::raw_h1(a.bytes, a.close),
            Reply::Close => plan::close_h1(),
        }
    }

    /// The profile checks the head (`Runtime::check_head`): a route it answers before the
    /// body (`before_body`) answers now, the body then drained by its framing before the
    /// route's connection fate applies (`drain`), or not read at all (`ignore`). Any other
    /// request reads its body first, and [`HttpHandler::respond`] completes the check.
    async fn before_body(
        &self,
        _conn: &ConnInfo,
        head: &RequestHead,
        anomalies: &[Anomaly],
        info: &BodyInfo,
    ) -> BodyAction {
        let v = view::from_h1_head(head, anomalies);
        // Recorded as it stands if the connection is stopped before the engine gets further.
        self.open.lock().waiting = Some(never_asked(
            info.index,
            v.clone(),
            head.raw.bytes().clone(),
            Some(head.raw.bytes().clone()),
            true,
        ));
        let early = self
            .session
            .before_body(ExchangeIn {
                key: info.index,
                view: &v,
                raw: head.raw.bytes().clone(),
                head_raw: Some(head.raw.bytes().clone()),
                h2: false,
                head_request: head.method.as_slice().eq_ignore_ascii_case(b"HEAD"),
                streamed_body: None,
                cut: false,
                trailers: Vec::new(),
                trailers_omitted: 0,
                interim_writable: true,
                done: Default::default(),
            })
            .await;
        if matches!(early, HeadReply::Early(..)) {
            let mut open = self.open.lock();
            open.waiting = None;
            open.early = Some(info.index);
        }
        match early {
            // The route's `before: body` interim responses (`100 Continue`…) leave now; with
            // none, the connection policy's own `Expect` handling applies.
            HeadReply::Read(interim) => BodyAction::Read {
                interim: plan::interim_h1(&interim),
            },
            HeadReply::Early(p, BodyFate::Drain) => BodyAction::RespondThenDrain {
                plan: plan::to_h1(&p),
            },
            HeadReply::Early(p, BodyFate::Ignore) => BodyAction::Respond {
                plan: plan::to_h1(&p),
                drain_body: false,
            },
        }
    }

    fn on_event(&self, _conn: &ConnInfo, event: &HttpEvent) {
        match event {
            HttpEvent::Credential {
                index, credential, ..
            } => self.session.engine_credential(*index, credential.clone()),
            HttpEvent::Unanswered { index, cause } => {
                self.open.lock().gone = Some((*index, end_reason(cause)));
            }
            HttpEvent::RequestReceived { index, request } => {
                self.announced(never_asked(
                    *index,
                    view::from_h1(request),
                    raw_request(request),
                    Some(request.head.raw.bytes().clone()),
                    !request.body.complete,
                ));
            }
            HttpEvent::Unparseable { index, input } => {
                self.announced(never_asked(
                    *index,
                    view::from_unparseable(input),
                    input.raw.bytes().clone(),
                    None,
                    input.cause == UnparseableCause::Limit,
                ));
            }
            // The connection policy answered it without the handler.
            HttpEvent::ResponseSent {
                index,
                bytes,
                complete,
                ..
            } => {
                if let Some(mut request) = self.claim(*index) {
                    request.cause = "policy";
                    request.answered = *complete && *bytes > 0;
                    self.record(request);
                }
            }
            _ => {}
        }
    }
}

/// Serves an HTTP/1 connection until it ends or `ctx.cancel` fires.
pub async fn serve(
    io: BoxedIo,
    conn: ConnInfo,
    policy: Arc<ConnPolicy>,
    session: Arc<HttpSession>,
    ctx: &SessionCtx,
) -> SessionEnd {
    let handler = Arc::new(H1Front {
        session,
        open: parking_lot::Mutex::default(),
    });
    let run =
        rsh_http::serve_connection_with_abort(io, conn, policy, handler.clone(), ctx.env.clone());
    let reason = tokio::select! {
        r = run => match r {
            Ok(served) => {
                if let Some(io) = served.reset {
                    ctx.reset_connection();
                    drop(io);
                }
                end_reason(&served.summary.end)
            }
            Err(e) => {
                tracing::warn!(error = %e, "HTTP/1 engine refused the connection policy");
                "engine_error"
            }
        },
        () = ctx.cancel.cancelled() => "cancelled",
    };
    handler.close(reason);
    SessionEnd::reason(reason)
}
