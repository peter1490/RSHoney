//! Forwarding decided by the service descriptor (`forwarding`, see [`ForwardingSpec`]).
//!
//! The engine never connects anywhere; without a policy the persona answers `direct-tcpip`
//! and `tcpip-forward` by itself. A descriptor that says more gets a [`ConnForward`] per
//! connection: each `direct-tcpip` request goes through the descriptor's rules (first match
//! wins) to one of the persona's own answer, a refusal with the descriptor's code and text,
//! accept-and-discard, accept-and-close, or the decoy's twin. Nothing is ever dialled from
//! the request: a `twin` rule names a service of the twin's lease, and the channel is relayed
//! to that endpoint (never to the host the client named), only when the decoy has a twin, the
//! actor qualifies under the twin policy and a twin is free; otherwise the rule's fallback
//! applies. `tcpip-forward` is the persona's or refused: no connection is ever fed into a
//! remote forward.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rsh_base::{BoxFuture, BoxedIo};
use rsh_core::event::{Payload, TwinDetail, TwinState};
use rsh_proto_ssh::{
    DirectTcpipRequest, ForwardDecision, ForwardPolicy, RemoteForwardDecision, RemoteForwardRequest,
};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::descriptor::{ForwardAction, ForwardingSpec, RemoteForwardAction};
use super::twin::SharedSlot;
use crate::events::Emitter;
use crate::services::{DecoyContext, SessionCtx};
use crate::shared::auth::HoneyAuth;
use crate::twin::{DecoyTwin, TwinManager, TwinShare};
use rsh_twin::ActivityHandle;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

/// Longest host name matched against the rules' patterns (longer ones match only `*`).
const MAX_MATCHED_HOST: usize = 1024;

/// The decoy's twin, when the forwarding rules may use it.
struct TwinPath {
    decoy: Arc<DecoyTwin>,
    manager: Arc<TwinManager>,
}

/// The forwarding settings of one instance.
pub struct Forwarding {
    spec: ForwardingSpec,
    twin: Option<TwinPath>,
    auth: Arc<HoneyAuth>,
    /// How long an actor's twin is kept without a connection (`twin_shell.keep_secs`).
    keep: Duration,
}

impl std::fmt::Debug for Forwarding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarding")
            .field("twin", &self.twin.is_some())
            .finish_non_exhaustive()
    }
}

impl Forwarding {
    /// The settings, or `None` when the descriptor leaves everything to the persona (no
    /// policy is handed to the engine then, as before).
    pub fn build(
        spec: &ForwardingSpec,
        keep: Duration,
        ctx: &DecoyContext<'_>,
        warnings: &mut Vec<String>,
    ) -> Option<Arc<Self>> {
        if spec.is_persona_only() {
            return None;
        }
        let uses_twin = spec.uses_twin();
        let twin = match (&ctx.twin, &ctx.shared.twins) {
            (Some(decoy), Some(manager)) if uses_twin => Some(TwinPath {
                decoy: decoy.clone(),
                manager: manager.clone(),
            }),
            _ => {
                if uses_twin {
                    warnings.push(
                        "forwarding: a direct-tcpip rule hands channels to the twin but the decoy \
                         has no twin policy: those rules use their fallback"
                            .into(),
                    );
                }
                None
            }
        };
        Some(Arc::new(Self {
            spec: spec.clone(),
            twin,
            auth: Arc::new(ctx.auth.clone()),
            keep,
        }))
    }

    /// The policy of one connection. `slot`: the twin its sessions hold too, when they are
    /// carried to one (`twin_shell`).
    pub fn for_connection(
        self: &Arc<Self>,
        ctx: SessionCtx,
        slot: Option<Arc<SharedSlot>>,
    ) -> Arc<ConnForward> {
        Arc::new(ConnForward {
            shared: self.clone(),
            ctx,
            slot,
        })
    }
}

/// Case-insensitive wildcard match (`*` any run, `?` one character), iterative.
fn wildcard(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if text.len() > MAX_MATCHED_HOST {
        return false;
    }
    let p: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let t: Vec<char> = text.chars().flat_map(char::to_lowercase).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some((pi, ti));
                pi = pi.saturating_add(1);
            }
            Some(c) if *c == '?' || Some(c) == t.get(ti) => {
                pi = pi.saturating_add(1);
                ti = ti.saturating_add(1);
            }
            _ => match star {
                Some((sp, st)) => {
                    pi = sp.saturating_add(1);
                    ti = st.saturating_add(1);
                    star = Some((sp, ti));
                }
                None => return false,
            },
        }
    }
    p.get(pi..)
        .is_some_and(|rest| rest.iter().all(|c| *c == '*'))
}

/// One connection's forwarding policy.
pub struct ConnForward {
    shared: Arc<Forwarding>,
    ctx: SessionCtx,
    slot: Option<Arc<SharedSlot>>,
}

impl std::fmt::Debug for ConnForward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnForward").finish_non_exhaustive()
    }
}

fn simple(action: &ForwardAction) -> ForwardDecision {
    match action {
        ForwardAction::Persona | ForwardAction::Twin { .. } => ForwardDecision::Persona,
        ForwardAction::Refuse { code, description } => ForwardDecision::Refuse {
            code: *code,
            description: description.clone(),
        },
        ForwardAction::Discard => ForwardDecision::AcceptAndDiscard,
        ForwardAction::Close => ForwardDecision::AcceptAndClose,
    }
}

impl ConnForward {
    fn action_for(&self, req: &DirectTcpipRequest) -> &ForwardAction {
        let spec = &self.shared.spec.direct_tcpip;
        spec.rules
            .iter()
            .find(|r| {
                (r.ports.is_empty() || r.ports.contains(&req.port))
                    && (r.hosts.is_empty() || r.hosts.iter().any(|h| wildcard(h, &req.host)))
            })
            .map(|r| &r.action)
            .unwrap_or(&spec.otherwise)
    }

    fn twin_event(
        &self,
        state: TwinState,
        pool: &str,
        id: Option<String>,
        reason: Option<String>,
    ) -> rsh_core::event::Event {
        self.ctx.emitter.event(Payload::Twin(TwinDetail {
            id,
            pool: Some(pool.to_owned()),
            state: Some(state),
            reason,
            ..TwinDetail::default()
        }))
    }

    /// Relays the channel to `service` on the decoy's twin when the actor qualifies.
    async fn to_twin(&self, req: &DirectTcpipRequest, service: &str) -> Option<BoxedIo> {
        let twin = self.shared.twin.as_ref()?;
        let mut facts = twin.manager.first_byte_facts(
            &self.ctx.conn.decoy_id,
            self.ctx.actor.as_deref(),
            self.ctx.conn.peer.ip(),
            &self.ctx.conn.session_id,
            Some(twin.decoy.exposure.clone()),
        );
        let account = super::account(&req.principal, &req.username);
        facts.honey_credential_used |= self.shared.auth.is_honey(&account);
        if !facts.honey_credential_used
            && !facts.actor_watchlisted
            && facts.exploit_stage == rsh_twin::ExploitStage::None
        {
            return None;
        }
        // Counted by the pool's quotas against the actor key and the source address.
        let actor = self.ctx.actor.as_deref();
        let requester = TwinManager::requester(actor, self.ctx.conn.peer.ip());
        let acquiring =
            twin.manager
                .share_for(&twin.decoy, actor, &facts, &requester, self.shared.keep);
        let acquired = match &self.slot {
            Some(shared) => shared.acquire(acquiring).await,
            None => acquiring.await.map(Arc::new),
        };
        let slot = match acquired {
            Ok(s) => s,
            Err(refusal) => {
                let event = self.twin_event(
                    TwinState::Unavailable,
                    &twin.decoy.pool,
                    None,
                    Some(refusal.to_string()),
                );
                self.ctx.emitter.emit(event).await;
                return None;
            }
        };
        let timeout = Duration::from_millis(self.shared.spec.direct_tcpip.twin_connect_timeout_ms);
        let id = slot.lease().twin_id().to_string();
        let stream = match rsh_twin::relay::connect_service(slot.lease(), service, timeout).await {
            Ok(s) => s,
            Err(e) => {
                let event = self.twin_event(
                    TwinState::Unavailable,
                    &twin.decoy.pool,
                    Some(id),
                    Some(format!("direct-tcpip to twin service {service}: {e}")),
                );
                self.ctx.emitter.emit(event).await;
                slot.failed();
                return None;
            }
        };
        slot.shown();
        let mut detail = TwinDetail {
            id: Some(id.clone()),
            pool: Some(twin.decoy.pool.clone()),
            state: Some(TwinState::Attached),
            ..TwinDetail::default()
        };
        detail.extra.insert(
            "ssh_direct_tcpip".into(),
            json!({"service": service, "port": req.port}),
        );
        let event = self.ctx.emitter.event(Payload::Twin(detail));
        self.ctx.emitter.emit(event).await;
        let revoked = slot.lease().revoked();
        Some(Box::new(TwinChannel {
            stream,
            gone: Box::pin(revoked.clone().cancelled_owned()),
            revoked,
            activity: slot.lease().activity(),
            slot: Some(slot),
            emitter: self.ctx.emitter.clone(),
            pool: twin.decoy.pool.clone(),
            id,
            manager: twin.manager.clone(),
            session: self.ctx.conn.session_id.clone(),
        }))
    }
}

impl ForwardPolicy for ConnForward {
    fn direct_tcpip<'a>(
        &'a self,
        request: &'a DirectTcpipRequest,
    ) -> BoxFuture<'a, ForwardDecision> {
        Box::pin(async move {
            match self.action_for(request) {
                ForwardAction::Twin { service, fallback } => {
                    match self.to_twin(request, service).await {
                        Some(io) => ForwardDecision::Stream(io),
                        None => simple(fallback),
                    }
                }
                other => simple(other),
            }
        })
    }

    fn tcpip_forward<'a>(
        &'a self,
        _request: &'a RemoteForwardRequest,
    ) -> BoxFuture<'a, RemoteForwardDecision> {
        Box::pin(async move {
            match self.shared.spec.tcpip_forward {
                RemoteForwardAction::Persona => RemoteForwardDecision::Persona,
                RemoteForwardAction::Refuse => RemoteForwardDecision::Refuse,
            }
        })
    }
}

/// A `direct-tcpip` channel relayed to the twin: the twin connection and the slot that
/// keeps the twin pinned to the session, released (with the `detached` event) when the
/// engine drops the stream.
struct TwinChannel {
    stream: TcpStream,
    /// What passes either way keeps the twin's session from being idle.
    activity: ActivityHandle,
    /// The twin was taken back: the channel ends, though the machine may say nothing more.
    revoked: CancellationToken,
    gone: Pin<Box<WaitForCancellationFutureOwned>>,
    slot: Option<Arc<TwinShare>>,
    emitter: Arc<Emitter>,
    pool: String,
    id: String,
    /// Who says why the twin was taken back, and from which session.
    manager: Arc<TwinManager>,
    session: String,
}

impl Drop for TwinChannel {
    fn drop(&mut self) {
        let slot = self.slot.take();
        let emitter = self.emitter.clone();
        let revoked = self.revoked.is_cancelled();
        let (manager, session) = (self.manager.clone(), self.session.clone());
        let (id, pool) = (self.id.clone(), self.pool.clone());
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                let mut reason = String::from("ssh direct-tcpip channel closed");
                if revoked {
                    let cause = manager.why_taken(&id, &session).await;
                    reason = format!("{reason}: the twin was taken back: {cause}");
                }
                let event = emitter.event(Payload::Twin(TwinDetail {
                    id: Some(id),
                    pool: Some(pool),
                    state: Some(TwinState::Detached),
                    reason: Some(reason),
                    ..TwinDetail::default()
                }));
                emitter.emit(event).await;
                drop(slot);
            });
        }
    }
}

impl AsyncRead for TwinChannel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // The token first: a future that has resolved is not polled again.
        if self.revoked.is_cancelled() || self.gone.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let read = Pin::new(&mut self.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.activity.touch();
        }
        read
    }
}

impl AsyncWrite for TwinChannel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.revoked.is_cancelled() {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        let written = Pin::new(&mut self.stream).poll_write(cx, buf);
        if matches!(written, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.touch();
        }
        written
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
