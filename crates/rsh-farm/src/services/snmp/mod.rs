//! The `snmp` service: rsh-proto-snmp's agent on UDP surfaces of a decoy.
//!
//! One [`SnmpInstance`] per surface. `build()` loads the service descriptor
//! (`descriptor("snmp", <profile name>)`, see [`descriptor::SnmpServiceDescriptor`]), which
//! names the engine persona and the object tree (or a walk to import); everything an attacker
//! can observe comes from those documents (rule R1). Communities and USM users are decided by
//! the persona's accounts through [`SnmpAuth`], whose verdicts are immediate as the engine
//! requires. Datagrams go through [`datagram::Driver`] (timers fired on every datagram,
//! short delays folded into the reply, the engine's lock never held across an await) and the
//! engine's telemetry through [`datagram::Aggregator`] (per source and window, under a global
//! budget). See `README.md` in this directory, which also covers the `ike` service.
//!
//! A TCP surface with protocol `snmp` serves SNMP over TCP (RFC 3430) with
//! `rsh_proto_snmp::stream::serve_connection`, bounded by the persona's `safety.stream`. The
//! UDP and TCP surfaces of one decoy port share one agent (object tree, write overlays,
//! counters, USM state) when they are built from the same documents, as a real agent's
//! transports do ([`SnmpService`] keeps the shared cores). Notifications the persona
//! schedules (`notifications.send`) leave through the UDP surface's timer hook, from the
//! decoy's first address and the surface port until a datagram names the local address.

pub use crate::shared::datagram;
pub mod descriptor;
pub mod telemetry;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, Transport,
};
use rsh_core::Timestamp;
use rsh_core::event::{Payload, SnmpDetail};
use rsh_proto_snmp::persona::{DelayDesc, KeyDesc, OverBudget};
use rsh_proto_snmp::{
    AgentConfig, ObjectStore, SERVICE, SnmpAgent, SnmpEvent, SnmpObserver, SnmpPersona,
    TreeDescriptor, import,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::services::{
    DatagramIn, DatagramOut, DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd,
    TickCtx,
};
use crate::shared::auth::HoneyAuth;
use datagram::{Aggregator, AggregatorStats, Driver, DriverStats, Engine, EventBuffer, Out, Step};
use descriptor::{SnmpServiceDescriptor, load, parse_yaml, resolve_facts};
use telemetry::Mapper;

/// Engine name in events and metrics.
pub const ENGINE: &str = "snmp";
/// Items listed in one build warning.
const MAX_LISTED: usize = 5;

impl SnmpObserver for EventBuffer<SnmpEvent> {
    fn on_event(&self, event: SnmpEvent) {
        self.push(event);
    }
}

/// The agent's [`AuthPolicy`]: communities the persona table does not list are checked
/// against the descriptor's `community_accounts` (a community is accepted when it is the
/// password of one of them for service `snmp`); USM pass phrases (`from_policy` keys) are the
/// passwords of the persona's `snmp` accounts. Verdicts are synchronous.
#[derive(Clone, Debug)]
pub struct SnmpAuth {
    auth: HoneyAuth,
    community_accounts: Vec<String>,
}

impl SnmpAuth {
    /// A policy over `auth`.
    pub fn new(auth: HoneyAuth, community_accounts: Vec<String>) -> Self {
        Self {
            auth,
            community_accounts,
        }
    }

    /// The verdict on `credential`.
    pub fn decide(&self, credential: &CapturedCredential) -> AuthDecision {
        if credential.mechanism == "community" {
            if !matches!(credential.secret, CapturedSecret::Plaintext { .. }) {
                return AuthDecision::Reject;
            }
            for name in &self.community_accounts {
                let as_account = CapturedCredential {
                    username: Some(name.clone()),
                    domain: None,
                    ..credential.clone()
                };
                if let d @ AuthDecision::Accept { .. } = self.auth.decide(SERVICE, &as_account) {
                    return d;
                }
            }
            return AuthDecision::Reject;
        }
        self.auth.decide(SERVICE, credential)
    }
}

impl AuthPolicy for SnmpAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let d = self.decide(credential);
        Box::pin(async move { d })
    }

    fn known_password(
        &self,
        service: &str,
        username: &str,
        domain: Option<&str>,
    ) -> Option<String> {
        self.auth.known_password(service, username, domain)
    }
}

/// The agent, shared by the datagram driver and the stream connections of its surfaces.
pub type SharedAgent = Arc<std::sync::Mutex<SnmpAgent>>;

/// The agent behind its lock. The lock is never held across an await; a holder that
/// panicked leaves the agent as it was (the stream path reports it unavailable instead).
fn agent_of(agent: &std::sync::Mutex<SnmpAgent>) -> std::sync::MutexGuard<'_, SnmpAgent> {
    agent
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The agent as the datagram driver sees it.
pub struct SnmpEngine {
    agent: SharedAgent,
    events: Arc<EventBuffer<SnmpEvent>>,
}

impl std::fmt::Debug for SnmpEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnmpEngine")
            .field("tracked_sources", &agent_of(&self.agent).tracked_sources())
            .finish_non_exhaustive()
    }
}

fn outs(tx: Vec<rsh_proto_snmp::Transmit>) -> Vec<Out> {
    tx.into_iter()
        .map(|t| Out {
            peer: t.to,
            local: t.from,
            bytes: t.payload,
        })
        .collect()
}

impl Engine for SnmpEngine {
    type Event = SnmpEvent;

    fn datagram(
        &mut self,
        now: Duration,
        peer: SocketAddr,
        local: SocketAddr,
        bytes: &[u8],
    ) -> Step<SnmpEvent> {
        let tx = agent_of(&self.agent).handle_datagram(now, peer, local, bytes);
        Step {
            outs: outs(tx),
            events: self.events.drain(),
        }
    }

    fn timeout(&mut self, now: Duration) -> Step<SnmpEvent> {
        let tx = agent_of(&self.agent).handle_timeout(now);
        Step {
            outs: outs(tx),
            events: self.events.drain(),
        }
    }

    fn next_timeout(&mut self) -> Option<Duration> {
        agent_of(&self.agent).poll_timeout()
    }

    fn pending(&self) -> usize {
        agent_of(&self.agent).pending_responses()
    }

    fn flush(&mut self) -> Vec<SnmpEvent> {
        agent_of(&self.agent).flush_summaries();
        self.events.drain()
    }
}

/// Bounded state of an instance, for monitoring and tests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SnmpState {
    /// Sources the agent tracks (rate budgets and walk telemetry).
    pub tracked_sources: usize,
    /// Sources with a write overlay.
    pub overlay_sources: usize,
    /// Delayed answers waiting in the agent.
    pub pending_responses: usize,
    /// Engine events discarded because the drain buffer was full.
    pub engine_events_dropped: u64,
    /// Peers with a task waiting for a delayed answer.
    pub waiting: usize,
    /// Driver counters.
    pub driver: DriverStats,
    /// Telemetry aggregation.
    pub telemetry: AggregatorStats,
}

/// What the surfaces of one decoy port share: the agent, its datagram driver and its
/// telemetry.
pub struct SnmpCore {
    agent: SharedAgent,
    driver: Driver<SnmpEngine>,
    telemetry: Mutex<Aggregator>,
    mapper: Mapper,
    events: Arc<EventBuffer<SnmpEvent>>,
    env: Arc<dyn Env>,
    warnings: Vec<String>,
    /// Digest of every input of the build (documents, facts, persona accounts, addresses):
    /// a core is shared only between surfaces built from the same inputs.
    fingerprint: String,
    /// UDP surfaces served by this core (their timer hook drives the agent's timers).
    udp_surfaces: AtomicUsize,
}

impl std::fmt::Debug for SnmpCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnmpCore")
            .field("udp_surfaces", &self.udp_surfaces.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// One built SNMP surface (UDP datagrams or TCP streams) over its core.
pub struct SnmpInstance {
    profile: String,
    transport: Transport,
    core: Arc<SnmpCore>,
}

impl std::fmt::Debug for SnmpInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnmpInstance")
            .field("profile", &self.profile)
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl Drop for SnmpInstance {
    fn drop(&mut self) {
        if self.transport == Transport::Udp {
            let _ =
                self.core
                    .udp_surfaces
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                        Some(n.saturating_sub(1))
                    });
        }
    }
}

fn max_delay_us(d: &DelayDesc) -> u64 {
    match d {
        DelayDesc::Fixed { us } => u64::from(*us),
        DelayDesc::Uniform { min_us, max_us } => u64::from(*min_us.max(max_us)),
        DelayDesc::Empirical { samples_us } => {
            samples_us.iter().copied().max().map_or(0, u64::from)
        }
    }
}

/// The longest answer delay the persona can ask for, in milliseconds (rounded up).
fn persona_max_delay_ms(p: &SnmpPersona) -> u64 {
    let t = &p.timing;
    let base = [Some(&t.response), t.report.as_ref(), t.set.as_ref()]
        .into_iter()
        .flatten()
        .map(max_delay_us)
        .max()
        .unwrap_or(0);
    let varbinds = u64::try_from(p.limits.max_varbinds).unwrap_or(u64::MAX);
    let per = u64::from(t.per_varbind_us).saturating_mul(varbinds);
    let rate = match p.safety.rate.over_budget {
        OverBudget::Delay { max_delay_ms } => u64::from(max_delay_ms).saturating_mul(1_000),
        OverBudget::Silence => 0,
    };
    base.saturating_add(per)
        .saturating_add(rate)
        .div_ceil(1_000)
}

fn listed<T: std::fmt::Display>(items: impl Iterator<Item = T>) -> String {
    items
        .take(MAX_LISTED)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join("; ")
}

/// The documents and facts a core is built from.
struct Inputs {
    desc: SnmpServiceDescriptor,
    persona_text: String,
    tree_text: Option<String>,
    walk_text: Option<String>,
    facts: std::collections::BTreeMap<String, String>,
    warnings: Vec<String>,
    fingerprint: String,
}

impl Inputs {
    fn load(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let name = ctx.binding.profile.name();
        let mut warnings = Vec::new();
        let desc_text = load(ctx, "snmp", name)?;
        let desc: SnmpServiceDescriptor = parse_yaml(&format!("snmp/{name}"), &desc_text)?;
        let persona_text = load(ctx, "snmp-persona", &desc.persona)?;
        let tree_text = desc
            .tree
            .as_ref()
            .map(|t| load(ctx, "snmp-tree", t))
            .transpose()?;
        let walk_text = desc
            .walk
            .as_ref()
            .map(|w| load(ctx, "snmp-walk", w))
            .transpose()?;
        let facts = resolve_facts(ctx, "snmp-fact", &desc.facts, &mut warnings)?;
        let mut h = Sha256::new();
        for part in [
            desc_text.as_str(),
            persona_text.as_str(),
            tree_text.as_deref().unwrap_or_default(),
            walk_text.as_deref().unwrap_or_default(),
        ] {
            h.update(part.len().to_le_bytes());
            h.update(part.as_bytes());
        }
        h.update(serde_json::to_vec(&facts).unwrap_or_default());
        h.update(serde_json::to_vec(&ctx.persona.persona.accounts).unwrap_or_default());
        h.update(serde_json::to_vec(&ctx.decoy.addresses).unwrap_or_default());
        Ok(Self {
            desc,
            persona_text,
            tree_text,
            walk_text,
            facts,
            warnings,
            fingerprint: hex::encode(h.finalize()),
        })
    }
}

impl SnmpInstance {
    /// Builds the instance for one surface, with an agent of its own.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let core = SnmpCore::build(ctx, Inputs::load(ctx)?)?;
        Ok(Self::over(ctx, Arc::new(core)))
    }

    /// The instance of `ctx`'s surface over `core`.
    fn over(ctx: &DecoyContext<'_>, core: Arc<SnmpCore>) -> Self {
        if ctx.surface.transport == Transport::Udp {
            core.udp_surfaces.fetch_add(1, Ordering::Relaxed);
        }
        Self {
            profile: ctx.binding.profile.to_string(),
            transport: ctx.surface.transport,
            core,
        }
    }

    /// Bounded state (monitoring and tests).
    pub fn state(&self) -> SnmpState {
        self.core.state()
    }

    /// The engine's statistics and drop counters, as JSON (monitoring and tests).
    pub fn engine_counters(&self) -> serde_json::Value {
        self.core.engine_counters()
    }
}

impl SnmpCore {
    /// Builds the agent and its plumbing from `inputs`.
    fn build(ctx: &DecoyContext<'_>, inputs: Inputs) -> Result<Self, String> {
        let Inputs {
            desc,
            persona_text,
            tree_text,
            walk_text,
            facts,
            mut warnings,
            fingerprint,
        } = inputs;
        let name = ctx.binding.profile.name();
        desc.node
            .validate()
            .map_err(|e| format!("snmp/{name}: {e}"))?;
        let what = format!("snmp-persona/{}", desc.persona);
        let mut persona =
            SnmpPersona::from_yaml(&persona_text).map_err(|e| format!("{what}: {e}"))?;
        persona.facts.extend(facts);
        for w in persona.validate().map_err(|e| format!("{what}: {e}"))? {
            warnings.push(format!("{what}: {w}"));
        }

        let tree = match (&desc.tree, &desc.walk, &tree_text, &walk_text) {
            (Some(t), None, Some(text), _) => {
                TreeDescriptor::from_yaml(text).map_err(|e| format!("snmp-tree/{t}: {e}"))?
            }
            (None, Some(w), _, Some(text)) => {
                let source = format!("snmp-walk/{w}");
                let (tree, report) = import::import_walk(text, &source);
                if report.imported == 0 {
                    return Err(format!("{source}: no instance imported"));
                }
                if !report.skipped.is_empty() {
                    warnings.push(format!(
                        "{source}: {} records skipped ({})",
                        report.skipped.len(),
                        listed(report.skipped.iter().map(|(l, r)| format!("line {l}: {r}")))
                    ));
                }
                if !report.flagged.is_empty() {
                    warnings.push(format!(
                        "{source}: {} instances not preserved exactly by the text ({})",
                        report.flagged.len(),
                        listed(report.flagged.iter().map(|(o, r)| format!("{o}: {r}")))
                    ));
                }
                if !report.duplicates.is_empty() {
                    warnings.push(format!(
                        "{source}: {} duplicated identifiers (first kept)",
                        report.duplicates.len()
                    ));
                }
                tree
            }
            _ => {
                return Err(format!(
                    "snmp/{name}: exactly one of `tree` and `walk` must name the object tree"
                ));
            }
        };
        let (store, store_warnings) = ObjectStore::from_descriptor(&tree, &persona.encoding.values)
            .map_err(|e| format!("snmp object tree: {e}"))?;
        warnings.extend(
            store_warnings
                .into_iter()
                .map(|w| format!("snmp object tree: {w}")),
        );

        // Accounts the descriptor and the persona rely on.
        if !desc.community_accounts.is_empty() && persona.policy_access.is_none() {
            warnings.push(format!(
                "{what} has no policy_access: community_accounts are never consulted"
            ));
        }
        for a in &desc.community_accounts {
            if !ctx.auth.has_password(SERVICE, a, None) {
                warnings.push(format!(
                    "community account {a:?} has no password for service snmp in the persona"
                ));
            }
        }
        if let Some(v3) = &persona.v3 {
            for u in &v3.users {
                let from_policy = u
                    .auth
                    .as_ref()
                    .is_some_and(|a| a.key == KeyDesc::FromPolicy)
                    || u.privacy
                        .as_ref()
                        .is_some_and(|p| p.key == KeyDesc::FromPolicy);
                if !from_policy {
                    continue;
                }
                let user = u
                    .name
                    .to_bytes()
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                if !ctx.auth.has_password(SERVICE, &user, None) {
                    warnings.push(format!(
                        "v3 user {user:?} takes its key from the persona accounts but none has a password for service snmp: it can never authenticate"
                    ));
                }
            }
        }
        let delay = persona_max_delay_ms(&persona);
        if delay > desc.node.max_fold_delay_ms {
            warnings.push(format!(
                "{what} delays answers up to {delay} ms, beyond node.max_fold_delay_ms ({} ms): later answers leave with the next timer tick (another node session)",
                desc.node.max_fold_delay_ms
            ));
        }
        let max_session = ctx.shared.config.limits.max_session_ms;
        if desc.node.max_fold_delay_ms >= max_session {
            warnings.push(format!(
                "node.max_fold_delay_ms ({} ms) is not below limits.max_session_ms ({max_session} ms)",
                desc.node.max_fold_delay_ms
            ));
        }

        let notifies = !persona.notifications.send.is_empty();
        let env = ctx.shared.env.clone();
        let events = Arc::new(EventBuffer::new(desc.node.max_engine_events));
        let auth = SnmpAuth::new(ctx.auth.clone(), desc.community_accounts.clone());
        let mut agent = SnmpAgent::new(AgentConfig {
            persona: Arc::new(persona),
            store: Arc::new(store),
            env: env.clone(),
            observer: events.clone(),
            auth_policy: Some(Arc::new(auth)),
            decoy_id: ctx.decoy.id.to_string(),
        })
        .map_err(|e| format!("{what}: {e}"))?;
        let amp = agent.amplification_report(MAX_LISTED);
        if !amp.is_empty() {
            warnings.push(format!(
                "instances whose smallest get answer exceeds the amplification cap (answered tooBig or not at all): {}",
                listed(amp.iter().map(|a| format!(
                    "{} ({} > {} bytes)",
                    a.oid, a.response_bytes, a.cap_bytes
                )))
            ));
        }
        // Whatever the report caused is not traffic.
        events.drain();
        // Scheduled notifications leave from the decoy's address (the first one of the
        // family of the first receiver) and the surface port, until a datagram names the
        // local address the agent answers from.
        if notifies {
            let wants_v6 = agent
                .persona()
                .notifications
                .send
                .first()
                .is_some_and(|n| n.to.is_ipv6());
            let address = ctx
                .decoy
                .addresses
                .iter()
                .find(|a| a.is_ipv6() == wants_v6)
                .or(ctx.decoy.addresses.first());
            match address {
                Some(a) => agent.set_notification_source(SocketAddr::new(*a, ctx.surface.port)),
                None => warnings.push(
                    "the persona schedules notifications but the decoy has no address: they leave only after a first datagram"
                        .into(),
                ),
            }
        }
        let agent: SharedAgent = Arc::new(std::sync::Mutex::new(agent));
        let now = env.monotonic();
        let settings = desc.node.clone();
        Ok(Self {
            agent: agent.clone(),
            driver: Driver::new(
                SnmpEngine {
                    agent,
                    events: events.clone(),
                },
                env.clone(),
                settings.clone(),
            ),
            telemetry: Mutex::new(Aggregator::new(settings.events, now)),
            mapper: Mapper {
                auth: ctx.auth.clone(),
                basis: desc.basis.basis(),
            },
            events,
            env,
            warnings,
            fingerprint,
            udp_surfaces: AtomicUsize::new(0),
        })
    }

    /// Bounded state (monitoring and tests).
    pub fn state(&self) -> SnmpState {
        let (tracked_sources, overlay_sources, pending_responses) = self.driver.with_engine(|e| {
            let a = agent_of(&e.agent);
            (
                a.tracked_sources(),
                a.overlay_sources(),
                a.pending_responses(),
            )
        });
        SnmpState {
            tracked_sources,
            overlay_sources,
            pending_responses,
            engine_events_dropped: self.events.dropped(),
            waiting: self.driver.waiting(),
            driver: self.driver.stats(),
            telemetry: self.telemetry.lock().stats(),
        }
    }

    /// The engine's statistics and drop counters, as JSON (monitoring and tests).
    pub fn engine_counters(&self) -> serde_json::Value {
        self.driver.with_engine(|e| {
            let a = agent_of(&e.agent);
            serde_json::json!({
                "drops": a.drops().snapshot(),
                "notifications": a.notification_counters(),
            })
        })
    }

    /// Publishes the telemetry the agent produced outside a datagram (stream connections),
    /// with `emitter` and `current` as the connection being served.
    async fn publish_pending(&self, emitter: &crate::events::Emitter, current: &ConnInfo) {
        let pending = self.events.drain();
        let events = {
            let now = self.env.monotonic();
            let wall = Timestamp::now(self.env.as_ref());
            let mut agg = self.telemetry.lock();
            let mut out = Vec::new();
            for ev in pending {
                for item in self.mapper.items(ev, emitter) {
                    if let Some(e) = agg.offer(now, wall, item, current) {
                        out.push(e);
                    }
                }
            }
            for s in agg.close_due(now) {
                out.push(datagram::summary_event(
                    emitter,
                    telemetry::summary_payload(&s),
                    &s,
                ));
            }
            out
        };
        for e in events {
            crate::shared::boxed::emit(emitter, e).await;
        }
    }

    /// Serves one SNMP-over-TCP connection with the shared agent.
    async fn serve_stream(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        {
            // The connection's window: its events are stamped with this session.
            let now = self.env.monotonic();
            let wall = Timestamp::now(self.env.as_ref());
            self.telemetry
                .lock()
                .datagram(now, wall, &ctx.conn, ctx.actor.as_deref(), 0);
        }
        let served = rsh_proto_snmp::stream::serve_connection(
            io,
            ctx.emitter.conn(),
            self.agent.clone(),
            ctx.env.clone(),
        );
        let result = tokio::select! {
            r = served => Some(r),
            () = ctx.cancel.cancelled() => None,
        };
        self.publish_pending(&ctx.emitter, &ctx.conn).await;
        match result {
            Some(Ok(summary)) => {
                let mut d = SnmpDetail::default();
                let x = &mut d.extra;
                x.insert("transport".into(), serde_json::json!("tcp"));
                x.insert("messages".into(), serde_json::json!(summary.messages));
                x.insert("responses".into(), serde_json::json!(summary.responses));
                x.insert("bytes_in".into(), serde_json::json!(summary.bytes_in));
                x.insert("bytes_out".into(), serde_json::json!(summary.bytes_out));
                x.insert("end".into(), serde_json::json!(summary.end));
                if !summary.unframed.is_empty() {
                    x.insert(
                        "unframed_hex".into(),
                        serde_json::json!(hex::encode(&summary.unframed)),
                    );
                }
                ctx.emitter.emit(ctx.emitter.event(Payload::Snmp(d))).await;
                SessionEnd::reason(datagram::variant_name(&summary.end))
            }
            Some(Err(e)) => {
                tracing::debug!(error = %e, "snmp stream ended on an i/o error");
                SessionEnd::reason("io_error")
            }
            None => SessionEnd::reason("cancelled"),
        }
    }

    async fn handle(self: Arc<Self>, d: DatagramIn, ctx: SessionCtx) -> Vec<Bytes> {
        datagram::serve(
            &self.driver,
            &self.telemetry,
            &self.env,
            &d.payload,
            &ctx,
            |ev, emitter| self.mapper.items(ev, emitter),
            telemetry::summary_payload,
        )
        .await
    }
}

impl ServiceInstance for SnmpInstance {
    fn profile(&self) -> Option<String> {
        Some(self.profile.clone())
    }

    fn warnings(&self) -> Vec<String> {
        self.core.warnings.clone()
    }

    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        if self.transport != Transport::Tcp {
            return Box::pin(async { SessionEnd::reason("unsupported_transport") });
        }
        Box::pin(self.core.clone().serve_stream(io, ctx))
    }

    fn datagram(self: Arc<Self>, d: DatagramIn, ctx: SessionCtx) -> BoxFuture<'static, Vec<Bytes>> {
        Box::pin(async move { self.core.clone().handle(d, ctx).await })
    }

    fn wants_tick(&self) -> bool {
        true
    }

    fn tick(self: Arc<Self>, now: Duration, ctx: TickCtx) -> BoxFuture<'static, Vec<DatagramOut>> {
        Box::pin(async move {
            let core = &self.core;
            if self.transport == Transport::Tcp && core.udp_surfaces.load(Ordering::Relaxed) > 0 {
                // A UDP surface of the same agent drives its timers and sends what they
                // release; only the streams' telemetry is published here.
                core.publish_pending(&ctx.emitter, &ctx.emitter.conn())
                    .await;
                return Vec::new();
            }
            datagram::tick(
                &core.driver,
                &core.telemetry,
                now,
                &ctx,
                |ev, emitter| core.mapper.items(ev, emitter),
                telemetry::summary_payload,
            )
            .await
        })
    }

    fn shutdown(self: Arc<Self>, ctx: TickCtx) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let core = &self.core;
            datagram::shutdown(
                &core.driver,
                &core.telemetry,
                &ctx,
                |ev, emitter| core.mapper.items(ev, emitter),
                telemetry::summary_payload,
            )
            .await;
        })
    }
}

/// The SNMP service. Keeps weak references to the instances it built so that monitoring and
/// tests can read their bounded state.
#[derive(Default)]
pub struct SnmpService {
    built: Mutex<Vec<Weak<SnmpInstance>>>,
    /// Cores by decoy, profile binding and port, shared by the UDP and TCP surfaces built
    /// from the same inputs.
    cores: Mutex<HashMap<String, Weak<SnmpCore>>>,
}

impl std::fmt::Debug for SnmpService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnmpService").finish_non_exhaustive()
    }
}

impl SnmpService {
    /// A service with no instance yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The live instances built by this service.
    pub fn instances(&self) -> Vec<Arc<SnmpInstance>> {
        let mut b = self.built.lock();
        b.retain(|w| w.strong_count() > 0);
        b.iter().filter_map(Weak::upgrade).collect()
    }
}

impl Service for SnmpService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["snmp"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Udp, Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        let inputs = Inputs::load(ctx)?;
        let key = format!(
            "{}|{}|{}",
            ctx.decoy.id, ctx.binding.profile, ctx.surface.port
        );
        let existing = {
            let mut cores = self.cores.lock();
            cores.retain(|_, w| w.strong_count() > 0);
            cores
                .get(&key)
                .and_then(Weak::upgrade)
                .filter(|c| c.fingerprint == inputs.fingerprint)
        };
        let core = match existing {
            Some(c) => c,
            None => {
                let c = Arc::new(SnmpCore::build(ctx, inputs)?);
                self.cores.lock().insert(key, Arc::downgrade(&c));
                c
            }
        };
        let instance = Arc::new(SnmpInstance::over(ctx, core));
        let mut b = self.built.lock();
        b.retain(|w| w.strong_count() > 0);
        b.push(Arc::downgrade(&instance));
        Ok(instance)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(SnmpService::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_core::persona::Persona;

    fn auth() -> HoneyAuth {
        HoneyAuth::from_persona(
            &Persona::from_yaml_str(
                r#"
persona: gw
host: { hostname: gw }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-01-01T00:00:00Z
accounts:
  - { username: snmp-ro, password: "honey-community", role: service, honey: true, services: [snmp] }
  - { username: ops, password: "usm-pass-1", role: operator, honey: true, services: [snmp] }
  - { username: web, password: "web-community", role: user, services: [http] }
"#,
            )
            .expect("persona"),
        )
    }

    fn community(c: &str) -> CapturedCredential {
        CapturedCredential {
            mechanism: "community".into(),
            username: None,
            domain: None,
            workstation: None,
            secret: CapturedSecret::Plaintext { password: c.into() },
        }
    }

    #[test]
    fn communities_are_the_passwords_of_the_listed_accounts() {
        let a = SnmpAuth::new(auth(), vec!["snmp-ro".into(), "web".into()]);
        assert_eq!(
            a.decide(&community("honey-community")),
            AuthDecision::Accept {
                principal: "snmp-ro".into()
            }
        );
        // An account of another service, and an unlisted snmp account, do not count.
        assert_eq!(a.decide(&community("web-community")), AuthDecision::Reject);
        assert_eq!(a.decide(&community("usm-pass-1")), AuthDecision::Reject);
        assert_eq!(
            a.known_password("snmp", "ops", None).as_deref(),
            Some("usm-pass-1")
        );
    }

    #[test]
    fn delays_are_bounded_by_the_persona() {
        assert_eq!(max_delay_us(&DelayDesc::Fixed { us: 1500 }), 1500);
        assert_eq!(
            max_delay_us(&DelayDesc::Uniform {
                min_us: 10,
                max_us: 20
            }),
            20
        );
        assert_eq!(
            max_delay_us(&DelayDesc::Empirical {
                samples_us: vec![3, 9, 4]
            }),
            9
        );
    }
}
