//! Stream transport (TCP, RFC 4120 §7.2.2): each message is preceded by its length as four
//! big-endian octets whose high bit is reserved. The password-change service uses the same
//! record framing over TCP.

use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;

use rsh_base::{ConnInfo, Env, Io};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::events::{AnomalyKind, EndReason, KdcEventKind, SessionSummary};
use crate::handler::KdcHandler;
use crate::kdc::{self, Ctx};
use crate::persona::{CloseStyle, EmptyRecord, ErrorAction, KdcPersona, Outcome, PersonaError};

/// Error before anything was served.
#[derive(Debug, thiserror::Error)]
pub enum KdcError {
    /// The persona is inconsistent; nothing was sent.
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// Which service a stream speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Service {
    Kdc,
    Kpasswd,
}

/// Serves one Kerberos (port 88) stream connection to its end.
///
/// The engine never binds or listens. It returns when the client closes, a timeout or limit
/// of the persona is reached, an error action closes the connection, or the handler signals
/// shutdown.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<KdcPersona>,
    handler: Arc<dyn KdcHandler>,
    env: Arc<dyn Env>,
) -> Result<SessionSummary, KdcError> {
    persona.validate()?;
    Ok(run(io, conn, persona, handler, env, Service::Kdc).await)
}

/// Serves one password-change (port 464) stream connection to its end.
pub async fn serve_kpasswd_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<KdcPersona>,
    handler: Arc<dyn KdcHandler>,
    env: Arc<dyn Env>,
) -> Result<SessionSummary, KdcError> {
    persona.validate()?;
    Ok(run(io, conn, persona, handler, env, Service::Kpasswd).await)
}

enum ReadEnd {
    /// Clean end of stream before the first octet.
    Closed,
    /// End of stream inside a record.
    Truncated(usize),
    Idle,
    Session,
    Shutdown,
    Io,
}

struct Limits {
    idle: Duration,
    deadline: Instant,
}

/// Fills `buf` completely, or reports why not.
async fn fill<R: AsyncReadExt + Unpin>(
    io: &mut R,
    buf: &mut [u8],
    lim: &Limits,
    shutdown: &mut rsh_base::BoxFuture<'_, ()>,
) -> Result<(), ReadEnd> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(slot) = buf.get_mut(filled..) else {
            return Err(ReadEnd::Io);
        };
        let now = Instant::now();
        if now >= lim.deadline {
            return Err(ReadEnd::Session);
        }
        let wait = lim.idle.min(lim.deadline.saturating_duration_since(now));
        let idle_hit = wait == lim.idle;
        tokio::select! {
            biased;
            _ = shutdown.as_mut() => return Err(ReadEnd::Shutdown),
            r = tokio::time::timeout(wait, io.read(slot)) => match r {
                Err(_) => return Err(if idle_hit { ReadEnd::Idle } else { ReadEnd::Session }),
                Ok(Err(_)) => return Err(ReadEnd::Io),
                Ok(Ok(0)) => return Err(if filled == 0 { ReadEnd::Closed } else { ReadEnd::Truncated(filled) }),
                Ok(Ok(n)) => filled = filled.saturating_add(n),
            }
        }
    }
    Ok(())
}

async fn run(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<KdcPersona>,
    handler: Arc<dyn KdcHandler>,
    env: Arc<dyn Env>,
    service: Service,
) -> SessionSummary {
    let mut io = io;
    let credentials = AtomicU32::new(0);
    let cfg = persona.transport.stream.clone();
    let lim = Limits {
        idle: Duration::from_millis(cfg.idle_timeout_ms),
        deadline: Instant::now() + Duration::from_millis(cfg.max_session_ms),
    };
    let mut shutdown = handler.shutdown_signal();
    let mut summary = SessionSummary {
        reason: EndReason::ClientClosed,
        requests: 0,
        bytes_in: 0,
        bytes_out: 0,
        tickets_issued: 0,
        errors: 0,
        credentials: 0,
    };
    let ctx_for = |mono: Duration| Ctx {
        persona: &persona,
        handler: handler.as_ref(),
        env: env.as_ref(),
        conn: &conn,
        mono,
        credentials: &credentials,
    };
    ctx_for(env.monotonic()).emit(KdcEventKind::SessionStart {
        transport: conn.transport,
    });

    let reason = loop {
        let mut hdr = [0u8; 4];
        match fill(&mut io, &mut hdr, &lim, &mut shutdown).await {
            Ok(()) => {}
            Err(end) => break read_end(&ctx_for(env.monotonic()), end),
        }
        summary.bytes_in = summary.bytes_in.saturating_add(4);
        let len = u32::from_be_bytes(hdr);
        let ctx = ctx_for(env.monotonic());
        if len == 0 && cfg.empty_record == EmptyRecord::CloseOnNextOctet {
            ctx.anomaly(AnomalyKind::Oversize, "record length 0".to_owned());
            // Whatever comes next ends the session.
            let mut next = [0u8; 1];
            match fill(&mut io, &mut next, &lim, &mut shutdown).await {
                Ok(()) => break EndReason::ClosedByPolicy,
                Err(end) => break read_end(&ctx_for(env.monotonic()), end),
            }
        }
        if len == 0 && cfg.empty_record == EmptyRecord::Ignore {
            ctx.anomaly(AnomalyKind::Oversize, "record length 0".to_owned());
            // Bounded like requests, so that empty records cannot keep a session forever.
            summary.requests = summary.requests.saturating_add(1);
            if summary.requests >= cfg.max_requests {
                break EndReason::RequestLimit;
            }
            continue;
        }
        let refusal = if len & 0x8000_0000 != 0 {
            ctx.anomaly(AnomalyKind::LengthHighBit, format!("{len:#010x}"));
            Some(Outcome::LengthHighBit)
        } else if len > cfg.max_request_bytes || len == 0 {
            ctx.anomaly(AnomalyKind::Oversize, format!("record length {len}"));
            Some(if len == 0 {
                Outcome::Malformed
            } else {
                Outcome::RequestTooLarge
            })
        } else {
            None
        };
        if let Some(o) = refusal {
            // The stream cannot be resynchronised: answer per persona, then close.
            let mut ans = match service {
                Service::Kdc => kdc::transport_error(&ctx, o, None),
                Service::Kpasswd => kdc::kpasswd_transport_error(&ctx, o),
            };
            if o == Outcome::Malformed && len == 0 {
                // An empty record is answered like any undecodable request and the stream
                // stays usable.
                summary.requests = summary.requests.saturating_add(1);
                if send(&mut io, &mut ans, &lim, &mut shutdown, &mut summary)
                    .await
                    .is_err()
                {
                    kdc::report(&ctx, &mut ans);
                    break EndReason::Io;
                }
                kdc::report(&ctx, &mut ans);
                if matches!(ans.action, ErrorAction::Close | ErrorAction::ReplyClose) {
                    break EndReason::ClosedByPolicy;
                }
                continue;
            }
            let _ = send(&mut io, &mut ans, &lim, &mut shutdown, &mut summary).await;
            kdc::report(&ctx, &mut ans);
            break EndReason::ClosedByPolicy;
        }
        let Ok(len) = usize::try_from(len) else {
            break EndReason::ClosedByPolicy;
        };
        let mut body = vec![0u8; len];
        if let Err(end) = fill(&mut io, &mut body, &lim, &mut shutdown).await {
            let end = match end {
                ReadEnd::Closed => ReadEnd::Truncated(0),
                e => e,
            };
            break read_end(&ctx, end);
        }
        summary.bytes_in = summary.bytes_in.saturating_add(len as u64);
        summary.requests = summary.requests.saturating_add(1);
        let ctx = ctx_for(env.monotonic());
        let mut ans = match service {
            Service::Kdc => kdc::process(&ctx, &body, None).await,
            Service::Kpasswd => kdc::process_kpasswd(&ctx, &body, None),
        };
        if send(&mut io, &mut ans, &lim, &mut shutdown, &mut summary)
            .await
            .is_err()
        {
            kdc::report(&ctx, &mut ans);
            break EndReason::Io;
        }
        kdc::report(&ctx, &mut ans);
        if matches!(ans.action, ErrorAction::Close | ErrorAction::ReplyClose) {
            break EndReason::ClosedByPolicy;
        }
        if cfg.close_after_reply && ans.bytes.is_some() {
            break EndReason::ClosedAfterReply;
        }
        if summary.requests >= cfg.max_requests {
            break EndReason::RequestLimit;
        }
    };
    if cfg.close == CloseStyle::Shutdown {
        let _ = io.shutdown().await;
    }
    summary.reason = reason;
    summary.credentials = credentials.load(std::sync::atomic::Ordering::Relaxed);
    ctx_for(env.monotonic()).emit(KdcEventKind::SessionEnd(summary.clone()));
    summary
}

fn read_end(ctx: &Ctx<'_>, end: ReadEnd) -> EndReason {
    match end {
        ReadEnd::Closed => EndReason::ClientClosed,
        ReadEnd::Truncated(n) => {
            ctx.anomaly(
                AnomalyKind::TruncatedRecord,
                format!("{n} octets of an incomplete record"),
            );
            EndReason::ClientClosed
        }
        ReadEnd::Idle => EndReason::IdleTimeout,
        ReadEnd::Session => EndReason::SessionLimit,
        ReadEnd::Shutdown => EndReason::Shutdown,
        ReadEnd::Io => EndReason::Io,
    }
}

/// Waits the answer's delay, then writes it with its record length.
async fn send<W: AsyncWriteExt + Unpin>(
    io: &mut W,
    ans: &mut kdc::Answer,
    lim: &Limits,
    shutdown: &mut rsh_base::BoxFuture<'_, ()>,
    summary: &mut SessionSummary,
) -> Result<(), ()> {
    let Some(bytes) = ans.bytes.as_ref() else {
        return Ok(());
    };
    if ans.delay_ms > 0 {
        tokio::select! {
            biased;
            _ = shutdown.as_mut() => {
                ans.bytes = None;
                return Err(());
            }
            _ = tokio::time::sleep(Duration::from_millis(ans.delay_ms)) => {}
        }
    }
    let Ok(len) = u32::try_from(bytes.len()) else {
        return Err(());
    };
    let mut out = Vec::with_capacity(bytes.len().saturating_add(4));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    match tokio::time::timeout(lim.idle, async {
        io.write_all(&out).await?;
        io.flush().await
    })
    .await
    {
        Ok(Ok(())) => {
            summary.bytes_out = summary.bytes_out.saturating_add(out.len() as u64);
            if ans.issued {
                summary.tickets_issued = summary.tickets_issued.saturating_add(1);
            } else {
                summary.errors = summary.errors.saturating_add(1);
            }
            Ok(())
        }
        _ => {
            ans.bytes = None;
            Err(())
        }
    }
}
