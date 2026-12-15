//! HTTP/2 front-end: rsh-http2's engine with the session as its handler.

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, ConnInfo};
use rsh_fingerprint::http2::{Http2ClientPreface, Http2Priority, akamai_string};
use rsh_http2::{
    ClientFingerprint, CloseReason, H2Event, H2Handler, H2Persona, H2Request, ResponsePlan,
};

use super::plan;
use super::session::{ExchangeIn, HttpSession, Reply};
use super::view;
use crate::services::{SessionCtx, SessionEnd};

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

/// The Akamai-format fingerprint of an HTTP/2 client.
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

struct H2Front {
    session: Arc<HttpSession>,
}

impl H2Handler for H2Front {
    fn handle<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        request: H2Request,
    ) -> BoxFuture<'a, ResponsePlan> {
        Box::pin(async move {
            let v = view::from_h2(&request);
            let raw = view::h2_to_h1_bytes(&v);
            let head_request = v.method.eq_ignore_ascii_case(b"HEAD");
            let reply = self
                .session
                .exchange(ExchangeIn {
                    view: &v,
                    raw,
                    head_raw: None,
                    h2: true,
                    head_request,
                })
                .await;
            match reply {
                Reply::Profile(p) => plan::to_h2(&p),
                Reply::Twin { bytes, .. } => plan::twin_to_h2(&bytes),
                Reply::Close => ResponsePlan::Close { delay_ms: 0 },
            }
        })
    }

    fn on_event(&self, _conn: &ConnInfo, event: &H2Event) {
        match event {
            H2Event::ClientFingerprint(fp) => self.session.set_h2_fingerprint(akamai(fp)),
            H2Event::Credential { credential, .. } => {
                self.session.engine_credential(credential.clone());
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
    let handler = Arc::new(H2Front { session });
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
