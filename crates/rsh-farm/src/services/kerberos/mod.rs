//! Kerberos (KDC on port 88, password change on port 464) over TCP and UDP, with the
//! `rsh-proto-kerberos` engine.
//!
//! The KDC of a decoy comes from the service descriptor `descriptor("kerberos", <profile
//! name>)` ([`descriptor::KerberosDescriptor`]): the engine persona and the principal
//! directory it names, with `{{fact}}` placeholders filled from the decoy's facts. Bait keys
//! derive from the decoy persona's honey-account passwords (asked by the engine through
//! [`auth::KerberosAuth`]); the ticket-granting keys derive from a seed the node generates once
//! per decoy and keeps (`catalog.persistent`), so tickets stay valid across restarts and no
//! real key can be configured. The tickets it issues are recorded in the node's state store
//! ([`tickets::NodeTicketStore`]), so a ticket presented later is traced to its session. Realm referrals and cross-realm names are answered as the
//! persona says; nothing is ever forwarded or followed.
//!
//! Datagrams are answered sans-IO, within the persona's reply limits and the node's
//! amplification ratio; events are aggregated per source (descriptor `node.events`).

pub mod auth;
pub mod descriptor;
pub mod telemetry;
pub mod tickets;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{AuthPolicy, BoxFuture, BoxedIo, ConnInfo, Transport};
use rsh_core::Timestamp;
use rsh_core::event::{LineCommand, LineDetail, Payload};
use rsh_proto_kerberos::principal::DirectoryDescriptor;
use rsh_proto_kerberos::{
    DatagramAction, DecoyState, HeuristicTable, KdcDatagram, KdcEvent, KdcHandler, KdcPersona,
    MemoryPrincipalStore, PrincipalStore,
};
use tokio_util::sync::CancellationToken;

use crate::catalog::world::DecoyWorld;
use crate::catalog::world::principals as world_principals;
use crate::events::anomaly_payload;
use crate::metrics::Metrics;
use crate::shared::descriptor::{load_text as load, parse_yaml};
use crate::shared::env::SeededEnv;
use crate::shared::facts::{
    load_with_facts, resolve_text_facts as resolve_facts, substitute_braces as substitute,
};
use crate::shared::honeytokens::TokenPlace;
use crate::shared::pump::{BridgeLimits, EventPump};
use crate::shared::text::label_any as label;
use crate::shared::window::{Aggregator, WindowSummary, reply_bound, summary_event};

/// Name of the directory services' event queue in `events_dropped` events (shared with
/// LDAP).
const EVENT_QUEUE: &str = "directory-bridge";
use crate::services::{
    DatagramIn, DatagramOut, DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd,
    TickCtx,
};
use auth::KerberosAuth;
use descriptor::{DIRECTORY_KIND, KIND, KerberosDescriptor, PERSONA_KIND};
use telemetry::{KdcTelemetry, Pending};

/// Engine name.
pub const ENGINE: &str = "kerberos";
/// Most engine events kept for one datagram.
const MAX_DATAGRAM_EVENTS: usize = 64;

/// The Kerberos service.
#[derive(Debug, Default)]
pub struct KerberosService;

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(KerberosService)
}

impl Service for KerberosService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["kerberos", "kpasswd"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp, Transport::Udp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        build(ctx).map(|i| Arc::new(i) as Arc<dyn ServiceInstance>)
    }
}

/// What every session and datagram of one surface shares.
struct KdcShared {
    auth: Arc<KerberosAuth>,
    store: Arc<MemoryPrincipalStore>,
    state: Arc<DecoyState>,
    tickets: Arc<tickets::NodeTicketStore>,
    telemetry: KdcTelemetry,
}

tokio::task_local! {
    /// The events of the datagram being handled.
    static COLLECT: Arc<Mutex<Vec<KdcEvent>>>;
}

/// The engine's view of the datagram service: events go to the datagram being handled.
struct DatagramHandler {
    shared: Arc<KdcShared>,
}

impl KdcHandler for DatagramHandler {
    fn on_event(&self, _conn: &ConnInfo, event: &KdcEvent) {
        let _ = COLLECT.try_with(|c| {
            let mut g = c.lock();
            if g.len() < MAX_DATAGRAM_EVENTS {
                g.push(event.clone());
            }
        });
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.shared.auth.as_ref()
    }

    fn principals(&self) -> &dyn PrincipalStore {
        self.shared.store.as_ref()
    }

    fn state(&self) -> &DecoyState {
        &self.shared.state
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
}

/// The engine's view of one stream session.
struct StreamHandler {
    shared: Arc<KdcShared>,
    pump: Arc<EventPump>,
    cancel: CancellationToken,
    pending: Mutex<Pending>,
}

impl StreamHandler {
    fn flush(&self) {
        let item = {
            let mut p = self.pending.lock();
            self.shared.telemetry.flush(self.pump.emitter(), &mut p)
        };
        if let Some(i) = item {
            self.pump.push(i.event);
        }
    }
}

impl KdcHandler for StreamHandler {
    fn on_event(&self, _conn: &ConnInfo, event: &KdcEvent) {
        let items = {
            let mut p = self.pending.lock();
            self.shared
                .telemetry
                .events(self.pump.emitter(), &mut p, event)
        };
        for i in items {
            self.pump.push(i.event);
        }
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.shared.auth.as_ref()
    }

    fn principals(&self) -> &dyn PrincipalStore {
        self.shared.store.as_ref()
    }

    fn state(&self) -> &DecoyState {
        &self.shared.state
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.cancel.cancelled())
    }
}

/// One Kerberos or kpasswd surface of one decoy.
pub struct KerberosInstance {
    profile: String,
    warnings: Vec<String>,
    persona: Arc<KdcPersona>,
    shared: Arc<KdcShared>,
    kpasswd: bool,
    datagram: Option<KdcDatagram>,
    aggregator: Mutex<Aggregator>,
    ratio: f64,
    delay_cap: Duration,
    bridge: BridgeLimits,
}

impl std::fmt::Debug for KerberosInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KerberosInstance")
            .field("profile", &self.profile)
            .field("realm", &self.persona.realm.name)
            .field("kpasswd", &self.kpasswd)
            .field("datagram", &self.datagram.is_some())
            .finish_non_exhaustive()
    }
}

fn build(ctx: &DecoyContext<'_>) -> Result<KerberosInstance, String> {
    let mut warnings = Vec::new();
    let kpasswd = match ctx.surface.protocol.to_ascii_lowercase().as_str() {
        "kerberos" => false,
        "kpasswd" => true,
        other => return Err(format!("kerberos: protocol {other} is not served")),
    };
    let name = ctx.binding.profile.name();
    let text = load(ctx, KIND, name)
        .map_err(|e| format!("the kerberos service needs a descriptor: {e}"))?;
    let d = KerberosDescriptor::parse(&text).map_err(|e| format!("{KIND}/{name}: {e}"))?;
    let facts = resolve_facts(ctx, KIND, &d.facts).map_err(|e| format!("{KIND}/{name}: {e}"))?;

    let persona_text = load_with_facts(ctx, PERSONA_KIND, &d.persona, &facts)?;
    let persona = KdcPersona::from_yaml(&persona_text)
        .map_err(|e| format!("{PERSONA_KIND}/{}: {e}", d.persona))?;
    if kpasswd && !persona.served.kpasswd {
        return Err(format!(
            "persona {} does not serve kpasswd: remove the kpasswd surface",
            d.persona
        ));
    }
    if !kpasswd && !persona.served.as_req && !persona.served.tgs_req {
        return Err(format!("persona {} serves no KDC exchange", d.persona));
    }

    let directory_text = load_with_facts(ctx, DIRECTORY_KIND, &d.directory, &facts)?;
    let what = format!("{DIRECTORY_KIND}/{}", d.directory);
    let mut dd: DirectoryDescriptor = parse_yaml(&what, &directory_text)?;
    if let Some(spec) = &d.world {
        let view = DecoyWorld::open(&ctx.persona.persona, ctx.catalog)
            .map_err(|e| format!("{KIND}/{name}: {e}"))?;
        world_principals::merge(&view, spec, &mut dd)
            .map_err(|e| format!("{KIND}/{name}: world: {e}"))?;
    }
    if !dd.realm.eq_ignore_ascii_case(&persona.realm.name) {
        warnings.push(format!(
            "directory realm {} is not the persona's realm {}",
            dd.realm, persona.realm.name
        ));
    }

    let mut domains = BTreeMap::new();
    for (k, v) in &d.accounts.domains {
        let w = format!("{KIND}/{name} accounts.domains");
        domains.insert(substitute(&w, k, &facts)?, substitute(&w, v, &facts)?);
    }
    let mut iterations = BTreeMap::new();
    for p in &dd.principals {
        if let Some(i) = p.iterations {
            iterations.insert(p.name.join("/").to_lowercase(), i);
        }
    }
    let auth = Arc::new(KerberosAuth::new(ctx.auth, &domains, iterations));
    for p in &dd.principals {
        let Some(b) = &p.bait else { continue };
        let display = p.name.join("/");
        if b.password.is_some() {
            return Err(format!(
                "{what}: principal {display} has a password written in the directory; use password_from_auth_policy so that bait keys come from the decoy persona's honey accounts"
            ));
        }
        if b.password_from_auth_policy && !auth.has_account_password(&display, &persona.realm.name)
        {
            warnings.push(format!(
                "bait principal {display} has no persona account with a password for kerberos: it has no keys"
            ));
        }
    }
    let store =
        Arc::new(MemoryPrincipalStore::from_descriptor(&dd).map_err(|e| format!("{what}: {e}"))?);

    // Ticket-granting keys: from a seed generated once per decoy and kept by the node.
    let env = ctx.shared.env.clone();
    let seed = ctx
        .catalog
        .persistent(KIND, &format!("{}-tgs-seed", ctx.decoy.id), &mut || {
            let mut b = vec![0u8; 32];
            env.fill_random(&mut b);
            b
        })
        .map_err(|e| format!("kerberos key seed: {e}"))?;
    let seeded = SeededEnv::new(ctx.shared.env.clone(), &seed, "kerberos-tgs");
    // Issued tickets are recorded in the node's state store, so that a ticket presented
    // later (after a restart too) is traced to the session that received it.
    let decoy_id = ctx.decoy.id.to_string();
    let tickets = Arc::new(tickets::NodeTicketStore::new(
        ctx.shared.state.clone(),
        &decoy_id,
        d.node.max_ticket_records,
    ));
    let state = Arc::new(DecoyState::with_store(
        &seeded,
        &persona,
        HeuristicTable::shipped(),
        tickets.clone(),
        decoy_id,
    ));

    let telemetry = KdcTelemetry {
        auth: auth.clone(),
        place: TokenPlace {
            decoy: ctx.decoy.id.to_string(),
            profile: ctx.binding.profile.to_string(),
        },
        honeytokens: ctx.shared.honeytokens.clone(),
        basis: d.basis.basis(),
    };
    let shared = Arc::new(KdcShared {
        auth,
        store,
        state,
        tickets,
        telemetry,
    });
    let persona = Arc::new(persona);
    let datagram = match ctx.surface.transport {
        Transport::Udp => {
            let handler = Arc::new(DatagramHandler {
                shared: shared.clone(),
            }) as Arc<dyn KdcHandler>;
            let decoy = ctx.decoy.id.to_string();
            let k = if kpasswd {
                KdcDatagram::kpasswd(persona.clone(), handler, ctx.shared.env.clone(), decoy)
            } else {
                KdcDatagram::new(persona.clone(), handler, ctx.shared.env.clone(), decoy)
            };
            Some(k.map_err(|e| format!("{PERSONA_KIND}/{}: {e}", d.persona))?)
        }
        _ => None,
    };
    Ok(KerberosInstance {
        profile: ctx.binding.profile.to_string(),
        warnings,
        persona,
        shared,
        kpasswd,
        datagram,
        aggregator: Mutex::new(Aggregator::new(
            d.node.events.clone(),
            ctx.shared.env.monotonic(),
        )),
        ratio: ctx.shared.config.limits.datagram.amplification_ratio,
        delay_cap: Duration::from_millis(d.node.max_reply_delay_ms),
        bridge: d.bridge,
    })
}

impl KerberosInstance {
    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        self.shared.tickets.preload().await;
        let (pump, task) = EventPump::start(&ctx, self.bridge.event_queue, EVENT_QUEUE);
        let handler = Arc::new(StreamHandler {
            shared: self.shared.clone(),
            pump: pump.clone(),
            cancel: ctx.cancel.clone(),
            pending: Mutex::new(Pending::default()),
        });
        let conn = ctx.emitter.conn();
        let h = handler.clone() as Arc<dyn KdcHandler>;
        let persona = self.persona.clone();
        let env = ctx.env.clone();
        let fut: BoxFuture<'static, _> = if self.kpasswd {
            Box::pin(rsh_proto_kerberos::serve_kpasswd_connection(
                io, conn, persona, h, env,
            ))
        } else {
            Box::pin(rsh_proto_kerberos::serve_connection(
                io, conn, persona, h, env,
            ))
        };
        let result = tokio::select! {
            r = fut => Some(r),
            () = ctx.cancel.cancelled() => None,
        };
        handler.flush();
        drop(handler);
        pump.finish(task).await;
        match result {
            None => SessionEnd::reason("cancelled"),
            Some(Ok(_)) if ctx.cancel.is_cancelled() => SessionEnd::reason("cancelled"),
            Some(Ok(summary)) => SessionEnd::reason(label(&summary.reason)),
            Some(Err(e)) => {
                tracing::warn!(error = %e, "KDC persona refused at session start");
                SessionEnd::reason("engine_error")
            }
        }
    }

    async fn serve_datagram(self: Arc<Self>, payload: Bytes, ctx: SessionCtx) -> Vec<Bytes> {
        let Some(kdc) = &self.datagram else {
            return Vec::new();
        };
        self.shared.tickets.preload().await;
        let peer = ctx.conn.peer;
        let mono = ctx.env.monotonic();
        let sink = Arc::new(Mutex::new(Vec::new()));
        let actions = COLLECT
            .scope(
                sink.clone(),
                kdc.handle_datagram(mono, peer, ctx.conn.local, &payload),
            )
            .await;
        let mut replies = Vec::new();
        let mut delay = Duration::ZERO;
        for a in actions {
            match a {
                DatagramAction::Send {
                    to,
                    bytes,
                    delay: d,
                } if to == peer => {
                    replies.push(Bytes::from(bytes));
                    delay = delay.max(d);
                }
                // Never anywhere but the source.
                DatagramAction::Send { .. } => {}
            }
        }
        let total: usize = replies.iter().map(Bytes::len).sum();
        let over = total > reply_bound(self.ratio, payload.len());
        if over {
            for _ in &replies {
                Metrics::inc(&ctx.metrics.datagram_amplification_refused);
            }
            replies.clear();
        }

        let events = std::mem::take(&mut *sink.lock());
        let telemetry = &self.shared.telemetry;
        let mut pending = Pending::default();
        let mut items = Vec::new();
        for e in &events {
            items.extend(telemetry.events(&ctx.emitter, &mut pending, e));
        }
        items.extend(telemetry.flush(&ctx.emitter, &mut pending));
        let wall = Timestamp::now(ctx.env.as_ref());
        let ip = peer.ip();
        let mut publish = Vec::new();
        {
            let mut agg = self.aggregator.lock();
            agg.datagram(
                mono,
                wall,
                &ctx.conn,
                ctx.actor.as_deref(),
                payload.len(),
                &replies,
            );
            if over && agg.offer(mono, ip, "node_amplification_bound", "node-bound", false) {
                publish.push(ctx.emitter.event(anomaly_payload(
                    ENGINE,
                    "reply_over_node_amplification",
                    "the reply exceeded the node's amplification ratio and was not sent",
                )));
            }
            for i in items {
                if agg.offer(mono, ip, &i.category, &i.dedup, i.always) {
                    publish.push(i.event);
                }
            }
        }
        for e in publish {
            ctx.emitter.emit(e).await;
        }
        // The persona's pacing, bounded by the descriptor.
        let wait = delay.min(self.delay_cap);
        if !replies.is_empty() && !wait.is_zero() {
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                () = ctx.cancel.cancelled() => return Vec::new(),
            }
        }
        replies
    }

    fn summary_payload(s: &WindowSummary) -> Payload {
        let mut d = LineDetail {
            protocol: Some(ENGINE.into()),
            verb: Some("SUMMARY".into()),
            ..LineDetail::default()
        };
        d.extra.insert(
            "aggregate".into(),
            serde_json::to_value(s).unwrap_or(serde_json::Value::Null),
        );
        Payload::Line(LineCommand {
            line: d,
            email: None,
        })
    }

    async fn publish(&self, ctx: &TickCtx, summaries: Vec<WindowSummary>) {
        for s in summaries {
            let e = summary_event(&ctx.emitter, Self::summary_payload(&s), &s);
            ctx.emitter.emit(e).await;
        }
    }
}

impl ServiceInstance for KerberosInstance {
    fn profile(&self) -> Option<String> {
        Some(self.profile.clone())
    }

    fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(self.serve_session(io, ctx))
    }

    fn datagram(
        self: Arc<Self>,
        datagram: DatagramIn,
        ctx: SessionCtx,
    ) -> BoxFuture<'static, Vec<Bytes>> {
        Box::pin(self.serve_datagram(datagram.payload, ctx))
    }

    fn wants_tick(&self) -> bool {
        self.datagram.is_some()
    }

    fn tick(self: Arc<Self>, now: Duration, ctx: TickCtx) -> BoxFuture<'static, Vec<DatagramOut>> {
        Box::pin(async move {
            let due = self.aggregator.lock().close_due(now);
            self.publish(&ctx, due).await;
            Vec::new()
        })
    }

    fn shutdown(self: Arc<Self>, ctx: TickCtx) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let now = ctx.env.monotonic();
            let all = self.aggregator.lock().close_all(now);
            self.publish(&ctx, all).await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_kerberos_and_kpasswd() {
        let s = service();
        assert_eq!(s.name(), ENGINE);
        assert_eq!(s.protocols(), &["kerberos", "kpasswd"]);
        assert_eq!(s.transports(), &[Transport::Tcp, Transport::Udp]);
    }
}
