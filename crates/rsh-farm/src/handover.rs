//! Stream hand-over to a twin beyond HTTP: a surface listed in `twins.stream.protocols` is
//! relayed, byte for byte from the first byte, to the twin service of the session's lease.
//!
//! * **Where**: the relay connects only to `lease.endpoint(service)`, an address the twin
//!   manager's driver assigned; nothing from the session chooses it.
//! * **Who**: the session qualifies through the twin manager (node rules, then the decoy's
//!   grants) on what is known at the first byte: the watch list, the exposure class, and what
//!   earlier sessions of the actor showed on the decoy ([`TwinManager::first_byte_facts`]: a
//!   honey login, a command, the furthest exploit stage), under the decoy's concurrency cap
//!   and the pool's limits. A refused session goes to the engine
//!   (`on_refusal: engine`, the default) or is closed (`close`).
//! * **Egress**: the twin kind's network must not allow what the decoy's egress policy
//!   denies ([`TwinManager::egress_check`]): with `egress.mode: deny_all` the kind must have
//!   no default route (`gateway`); with `fake_internet` a routed kind needs the node's fake
//!   internet; `fetch_proxy` grants narrow the fake internet's fetch policy to the decoys
//!   that have them; a `controlled_callback` is never provided (the decoy is refused at
//!   build).
//! * **Recording**: the attacker side is the session's own recorded stream; the twin side is
//!   wrapped by the session recorder (label `twin`), so both directions are in the recording.
//!   A recorder that must stop closes the twin gate and refuses the hand-over.
//! * **Kill switches**: the relay ends when the session is cancelled (node or decoy kill
//!   switch, removal, shutdown), when the lease is revoked (the gate tripping freezes the pool
//!   and revokes every lease), or when the gate closes.
//! * **Events**: `rshoney.twin` attached / detached / unavailable, the attached one marked as
//!   answered by the twin (`rshoney.response.basis: twin`); `rsh_farm_decoy_twin_sessions`,
//!   `rsh_farm_twin_refused` and `rsh_farm_twin_failures` count them.
//!
//! Mid-session takeover (the engine serves first, then hands the stream over) needs the engine
//! to hand back the bytes it consumed; only the HTTP service (request replay) and the RDP
//! service (before its own handshake) do. Other engines are relayed from the first byte or
//! not at all.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, BoxedIo};
use rsh_core::event::{Payload, TwinDetail, TwinState};
use rsh_core::fleet::{Decoy, Surface};
use rsh_recorder::{Initiator, Layer, StreamSpec};
use rsh_twin::relay::connect_service;
use rsh_twin::{NullObserver, NullTap, RelayContext, RelayEnd, RelayLimits, relay_stream};
use serde::{Deserialize, Serialize};

use crate::events::{Basis, annotate_response};
use crate::metrics::{DecoyCounter, Metrics};
use crate::services::{DatagramIn, DatagramOut, ServiceInstance, SessionCtx, SessionEnd, TickCtx};
use crate::twin::{DecoyTwin, TwinManager};

/// When the relay starts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoverMode {
    /// From the first byte: the engine never sees a qualified session.
    #[default]
    TwinFirst,
}

/// What a session the twin manager refuses gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnRefusal {
    /// The surface's engine (when the protocol has one; otherwise the stream is closed).
    #[default]
    Engine,
    /// The stream is closed.
    Close,
}

/// One protocol handed over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoverProtocol {
    /// Twin service endpoint (a `services[].name` of the twin kind).
    pub service: String,
    /// When the relay starts.
    #[serde(default)]
    pub mode: HandoverMode,
    /// What refused sessions get.
    #[serde(default)]
    pub on_refusal: OnRefusal,
}

/// `twins.stream`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamHandoverConfig {
    /// Surface protocol (`ssh`, `smtp`, `redis`…) → hand-over.
    pub protocols: BTreeMap<String, HandoverProtocol>,
    /// Limits of one relay (the lease's bandwidth and the decoy's `max_session_seconds`
    /// cap them further).
    #[serde(default = "default_relay_limits")]
    pub relay: RelayLimits,
}

/// Default relay limits: 10 min, 2 min idle, 64 MiB each way, 16 KiB chunks.
pub fn default_relay_limits() -> RelayLimits {
    RelayLimits {
        max_duration_ms: 600_000,
        idle_timeout_ms: 120_000,
        max_bytes_to_twin: 64 * 1024 * 1024,
        max_bytes_from_twin: 64 * 1024 * 1024,
        chunk_size: 16 * 1024,
        connect_timeout_ms: 5_000,
        shutdown_timeout_ms: 2_000,
        bandwidth_bytes_per_sec: None,
    }
}

impl StreamHandoverConfig {
    /// Refuses unusable settings.
    pub fn validate(&self) -> Result<(), String> {
        self.relay
            .validate()
            .map_err(|e| format!("twins.stream.relay: {e}"))?;
        for (p, h) in &self.protocols {
            if p.is_empty() || h.service.is_empty() {
                return Err("twins.stream.protocols: protocol and service must be named".into());
            }
        }
        Ok(())
    }
}

/// Whether a twin of `dt`'s kind respects the decoy's egress policy
/// ([`TwinManager::egress_check`], computed when the decoy's twin settings were built).
fn egress_allowed(dt: &DecoyTwin) -> Result<(), String> {
    dt.egress.clone()
}

/// Wraps `inner` (the surface's engine, if any) when the surface is handed over; returns it
/// unchanged otherwise. `None` in, `None` out unless the protocol is relay-only.
pub fn wrap(
    inner: Option<Arc<dyn ServiceInstance>>,
    _decoy: &Decoy,
    surface: &Surface,
    twin: Option<&Arc<DecoyTwin>>,
    manager: Option<&Arc<TwinManager>>,
    config: Option<&StreamHandoverConfig>,
) -> Option<Arc<dyn ServiceInstance>> {
    let (Some(dt), Some(manager), Some(cfg)) = (twin, manager, config) else {
        return inner;
    };
    if surface.transport != rsh_base::Transport::Tcp || surface.tls.is_some() {
        return inner;
    }
    let Some(protocol) = cfg.protocols.get(&surface.protocol) else {
        return inner;
    };
    let mut relay = cfg.relay.clone();
    relay.max_duration_ms = relay
        .max_duration_ms
        .min(u64::try_from(dt.max_session.as_millis()).unwrap_or(u64::MAX));
    Some(Arc::new(HandoverInstance {
        egress: egress_allowed(dt),
        inner,
        manager: manager.clone(),
        decoy: dt.clone(),
        protocol: protocol.clone(),
        relay,
    }))
}

/// A surface whose sessions go to a twin first.
pub struct HandoverInstance {
    inner: Option<Arc<dyn ServiceInstance>>,
    manager: Arc<TwinManager>,
    decoy: Arc<DecoyTwin>,
    protocol: HandoverProtocol,
    relay: RelayLimits,
    egress: Result<(), String>,
}

impl std::fmt::Debug for HandoverInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandoverInstance")
            .field("service", &self.protocol.service)
            .field("engine", &self.inner.is_some())
            .finish_non_exhaustive()
    }
}

fn end_label(end: &RelayEnd) -> String {
    match end {
        RelayEnd::Closed => "closed".into(),
        RelayEnd::Complete => "complete".into(),
        RelayEnd::Quiet => "quiet".into(),
        RelayEnd::Cancelled => "cancelled".into(),
        RelayEnd::Limit { limit } => format!("limit {limit:?}"),
        RelayEnd::Error { side, detail } => format!("error on {side:?}: {detail}"),
    }
}

impl HandoverInstance {
    async fn twin_event(
        &self,
        ctx: &SessionCtx,
        state: TwinState,
        id: Option<String>,
        reason: Option<String>,
        duration_ms: Option<u64>,
    ) {
        let mut event = ctx.emitter.event(Payload::Twin(TwinDetail {
            id,
            pool: Some(self.decoy.pool.clone()),
            state: Some(state),
            reason,
            duration_ms,
            ..TwinDetail::default()
        }));
        if state == TwinState::Attached {
            annotate_response(&mut event, Basis::Twin, None);
        }
        ctx.emitter.emit(event).await;
    }

    async fn refuse(&self, ctx: &SessionCtx, reason: String) {
        Metrics::inc(&ctx.metrics.twin_refused);
        self.twin_event(ctx, TwinState::Unavailable, None, Some(reason), None)
            .await;
    }

    /// Relays the session to its twin; gives the stream back when it is not handed over.
    async fn relay(&self, io: BoxedIo, ctx: &SessionCtx) -> Result<SessionEnd, BoxedIo> {
        if let Err(e) = &self.egress {
            self.refuse(ctx, e.clone()).await;
            return Err(io);
        }
        let gate = self.manager.gate().clone();
        if ctx.recorder.must_stop() {
            gate.recorder_failed("session recorder failed closed");
            self.refuse(ctx, "session recording failed".into()).await;
            return Err(io);
        }
        // What earlier sessions of this actor on the decoy showed (a honey login, a
        // command, an exploit stage, a statement the persona cannot answer) qualifies it now.
        if let Some(actor) = ctx.actor.as_deref() {
            self.manager.recall_actor(&ctx.conn.decoy_id, actor).await;
        }
        let facts = self.manager.first_byte_facts(
            &ctx.conn.decoy_id,
            ctx.actor.as_deref(),
            ctx.conn.peer.ip(),
            &ctx.conn.session_id,
            Some(self.decoy.exposure.clone()),
        );
        let requester = TwinManager::requester(ctx.actor.as_deref(), ctx.conn.peer.ip());
        let slot = match self
            .manager
            .acquire_for(&self.decoy, &facts, &requester)
            .await
        {
            Ok(s) => s,
            Err(r) => {
                self.refuse(ctx, r.to_string()).await;
                return Err(io);
            }
        };
        let twin_id = slot.lease.twin_id().to_string();
        let mut limits = self.relay.for_lease(&slot.lease);
        // The desired state's pool limits, as they are now.
        if let Some(size) = self.manager.pool_sizing(&self.decoy.pool) {
            if let Some(d) = size.max_session {
                limits.max_duration_ms = limits
                    .max_duration_ms
                    .min(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            }
            if let Some(d) = size.idle_timeout {
                limits.idle_timeout_ms = limits
                    .idle_timeout_ms
                    .min(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            }
        }
        let twin = match connect_service(
            &slot.lease,
            &self.protocol.service,
            Duration::from_millis(limits.connect_timeout_ms),
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                Metrics::inc(&ctx.metrics.twin_failures);
                self.twin_event(
                    ctx,
                    TwinState::Unavailable,
                    Some(twin_id),
                    Some(e.to_string()),
                    None,
                )
                .await;
                return Err(io);
            }
        };
        let mut conn = ctx.conn.clone();
        if let Ok(a) = twin.peer_addr() {
            conn.peer = a;
        }
        let twin_io = ctx.recorder.wrap(
            twin,
            StreamSpec {
                conn,
                layer: Layer::Wire,
                parent: None,
                initiator: Initiator::Decoy,
                label: Some("twin".into()),
            },
        );
        ctx.metrics.decoy(&ctx.conn.decoy_id, DecoyCounter::Twin);
        self.twin_event(ctx, TwinState::Attached, Some(twin_id.clone()), None, None)
            .await;
        let since = ctx.env.monotonic();
        let rctx = RelayContext::for_lease(
            &slot.lease,
            &self.protocol.service,
            ctx.env.clone(),
            Arc::new(NullTap),
            Arc::new(NullObserver),
        );
        let gate_closed = async {
            while gate.is_open() {
                tokio::select! {
                    () = gate.changed() => {}
                    () = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
            }
        };
        let (reason, detail) = tokio::select! {
            r = relay_stream(io, twin_io, &rctx, &limits) => match r {
                Ok(s) => {
                    slot.lease.touch();
                    ("twin_relay_ended", format!(
                        "{}; {} bytes to the twin, {} from it",
                        end_label(&s.end), s.bytes_to_twin, s.bytes_from_twin
                    ))
                }
                Err(e) => {
                    Metrics::inc(&ctx.metrics.twin_failures);
                    ("twin_relay_failed", e.to_string())
                }
            },
            () = ctx.cancel.cancelled() => ("cancelled", "session cancelled".to_owned()),
            () = gate_closed => ("twin_gate_closed", gate.reason().unwrap_or_else(|| "closed".into())),
        };
        let duration_ms = u64::try_from(ctx.env.monotonic().saturating_sub(since).as_millis()).ok();
        self.twin_event(
            ctx,
            TwinState::Detached,
            Some(twin_id),
            Some(detail),
            duration_ms,
        )
        .await;
        drop(slot);
        Ok(SessionEnd::reason(reason))
    }
}

impl ServiceInstance for HandoverInstance {
    fn profile(&self) -> Option<String> {
        self.inner.as_ref().and_then(|i| i.profile())
    }

    fn warnings(&self) -> Vec<String> {
        let mut w = self
            .inner
            .as_ref()
            .map(|i| i.warnings())
            .unwrap_or_default();
        if let Err(e) = &self.egress {
            w.push(format!("stream hand-over disabled: {e}"));
        }
        w.extend(
            self.decoy
                .egress_notes
                .iter()
                .map(|n| format!("twin egress: {n}")),
        );
        w
    }

    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async move {
            match self.relay(io, &ctx).await {
                Ok(end) => end,
                Err(io) => match (&self.inner, self.protocol.on_refusal) {
                    (Some(inner), OnRefusal::Engine) => inner.clone().serve(io, ctx).await,
                    _ => {
                        drop(io);
                        SessionEnd::reason("twin_refused")
                    }
                },
            }
        })
    }

    fn datagram(
        self: Arc<Self>,
        d: DatagramIn,
        ctx: SessionCtx,
    ) -> BoxFuture<'static, Vec<bytes::Bytes>> {
        match &self.inner {
            Some(i) => i.clone().datagram(d, ctx),
            None => Box::pin(async { Vec::new() }),
        }
    }

    fn wants_tick(&self) -> bool {
        self.inner.as_ref().is_some_and(|i| i.wants_tick())
    }

    fn tick(self: Arc<Self>, now: Duration, ctx: TickCtx) -> BoxFuture<'static, Vec<DatagramOut>> {
        match &self.inner {
            Some(i) => i.clone().tick(now, ctx),
            None => Box::pin(async { Vec::new() }),
        }
    }

    fn shutdown(self: Arc<Self>, ctx: TickCtx) -> BoxFuture<'static, ()> {
        match &self.inner {
            Some(i) => i.clone().shutdown(ctx),
            None => Box::pin(async {}),
        }
    }
}
