//! HTTP/1 front-end: rsh-http's engine with the session as its handler, answering on the
//! head when the profile's route says so (`before_body`).

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use rsh_base::{BoxedIo, ConnInfo};
use rsh_http::{
    Anomaly, BodyAction, BodyInfo, ConnPolicy, EndReason, Exchange, ExchangeInput, HttpEvent,
    HttpHandler, Request, RequestHead, ResponsePlan, UnparseableCause,
};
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

struct H1Front {
    session: Arc<HttpSession>,
    /// The request announced as not to be answered: its index and why.
    unanswered: parking_lot::Mutex<Option<(u64, &'static str)>>,
}

impl H1Front {
    /// The cause, when `index` is the request just announced as unanswered.
    fn take_unanswered(&self, index: u64) -> Option<&'static str> {
        self.unanswered
            .lock()
            .take()
            .filter(|(i, _)| *i == index)
            .map(|(_, cause)| cause)
    }
}

#[async_trait::async_trait]
impl HttpHandler for H1Front {
    async fn respond(&self, _conn: &ConnInfo, input: &ExchangeInput) -> ResponsePlan {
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
                done: Default::default(),
            })
            .await;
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
                *self.unanswered.lock() = Some((*index, end_reason(cause)));
            }
            HttpEvent::RequestReceived { index, request } => {
                if let Some(cause) = self.take_unanswered(*index) {
                    self.session.unanswered(Unanswered {
                        key: *index,
                        view: view::from_h1(request),
                        raw: raw_request(request),
                        head_raw: Some(request.head.raw.bytes().clone()),
                        h2: false,
                        cut: !request.body.complete,
                        cause,
                        answered: false,
                        counted: false,
                        judged: false,
                        credentials: Vec::new(),
                        body: None,
                    });
                }
            }
            HttpEvent::Unparseable { index, input } => {
                if let Some(cause) = self.take_unanswered(*index) {
                    self.session.unanswered(Unanswered {
                        key: *index,
                        view: view::from_unparseable(input),
                        raw: input.raw.bytes().clone(),
                        head_raw: None,
                        h2: false,
                        cut: input.cause == UnparseableCause::Limit,
                        cause,
                        answered: false,
                        counted: false,
                        judged: false,
                        credentials: Vec::new(),
                        body: None,
                    });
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
        unanswered: parking_lot::Mutex::new(None),
    });
    let run = rsh_http::serve_connection_with_abort(io, conn, policy, handler, ctx.env.clone());
    tokio::select! {
        r = run => match r {
            Ok(served) => {
                if let Some(io) = served.reset {
                    ctx.reset_connection();
                    drop(io);
                }
                SessionEnd::reason(end_reason(&served.summary.end))
            }
            Err(e) => {
                tracing::warn!(error = %e, "HTTP/1 engine refused the connection policy");
                SessionEnd::reason("engine_error")
            }
        },
        () = ctx.cancel.cancelled() => SessionEnd::reason("cancelled"),
    }
}
