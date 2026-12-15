//! HTTP/1 front-end: rsh-http's engine with the session as its handler.

use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use rsh_base::{BoxedIo, ConnInfo};
use rsh_http::{
    ConnPolicy, EndReason, Exchange, ExchangeInput, HttpEvent, HttpHandler, Request, ResponsePlan,
};

use super::plan;
use super::session::{ExchangeIn, HttpSession, Reply};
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
}

#[async_trait::async_trait]
impl HttpHandler for H1Front {
    async fn respond(&self, _conn: &ConnInfo, input: &ExchangeInput) -> ResponsePlan {
        let (v, raw, head_raw, head_request) = match &input.exchange {
            Exchange::Request(r) => (
                view::from_h1(r),
                raw_request(r),
                Some(r.head.raw.bytes().clone()),
                r.head.method.as_slice().eq_ignore_ascii_case(b"HEAD"),
            ),
            Exchange::Unparseable(u) => (
                view::from_unparseable(u),
                u.raw.bytes().clone(),
                None,
                false,
            ),
        };
        let reply = self
            .session
            .exchange(ExchangeIn {
                view: &v,
                raw,
                head_raw,
                h2: false,
                head_request,
            })
            .await;
        match reply {
            Reply::Profile(p) => plan::to_h1(&p),
            Reply::Twin { bytes, close } => plan::raw_h1(bytes, close),
            Reply::Close => plan::close_h1(),
        }
    }

    fn on_event(&self, _conn: &ConnInfo, event: &HttpEvent) {
        if let HttpEvent::Credential { credential, .. } = event {
            self.session.engine_credential(credential.clone());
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
    let handler = Arc::new(H1Front { session });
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
