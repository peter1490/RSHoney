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

pub use crate::shared::datagram;
pub mod descriptor;
pub mod telemetry;

use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, Transport,
};
use rsh_proto_snmp::persona::{DelayDesc, KeyDesc, OverBudget};
use rsh_proto_snmp::{
    AgentConfig, ObjectStore, SERVICE, SnmpAgent, SnmpEvent, SnmpObserver, SnmpPersona,
    TreeDescriptor, import,
};
use serde::Serialize;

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

/// The agent as the datagram driver sees it.
pub struct SnmpEngine {
    agent: SnmpAgent,
    events: Arc<EventBuffer<SnmpEvent>>,
}

impl std::fmt::Debug for SnmpEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnmpEngine")
            .field("tracked_sources", &self.agent.tracked_sources())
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
        let tx = self.agent.handle_datagram(now, peer, local, bytes);
        Step {
            outs: outs(tx),
            events: self.events.drain(),
        }
    }

    fn timeout(&mut self, now: Duration) -> Step<SnmpEvent> {
        let tx = self.agent.handle_timeout(now);
        Step {
            outs: outs(tx),
            events: self.events.drain(),
        }
    }

    fn next_timeout(&mut self) -> Option<Duration> {
        self.agent.poll_timeout()
    }

    fn pending(&self) -> usize {
        self.agent.pending_responses()
    }

    fn flush(&mut self) -> Vec<SnmpEvent> {
        self.agent.flush_summaries();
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

/// One built SNMP surface.
pub struct SnmpInstance {
    profile: String,
    driver: Driver<SnmpEngine>,
    telemetry: Mutex<Aggregator>,
    mapper: Mapper,
    events: Arc<EventBuffer<SnmpEvent>>,
    env: Arc<dyn Env>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for SnmpInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnmpInstance")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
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

impl SnmpInstance {
    /// Builds the instance for one surface.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let name = ctx.binding.profile.name();
        let mut warnings = Vec::new();
        let desc: SnmpServiceDescriptor =
            parse_yaml(&format!("snmp/{name}"), &load(ctx, "snmp", name)?)?;
        desc.node
            .validate()
            .map_err(|e| format!("snmp/{name}: {e}"))?;
        let what = format!("snmp-persona/{}", desc.persona);
        let mut persona = SnmpPersona::from_yaml(&load(ctx, "snmp-persona", &desc.persona)?)
            .map_err(|e| format!("{what}: {e}"))?;
        let facts = resolve_facts(ctx, "snmp-fact", &desc.facts, &mut warnings)?;
        persona.facts.extend(facts);
        for w in persona.validate().map_err(|e| format!("{what}: {e}"))? {
            warnings.push(format!("{what}: {w}"));
        }

        let tree = match (&desc.tree, &desc.walk) {
            (Some(t), None) => TreeDescriptor::from_yaml(&load(ctx, "snmp-tree", t)?)
                .map_err(|e| format!("snmp-tree/{t}: {e}"))?,
            (None, Some(w)) => {
                let source = format!("snmp-walk/{w}");
                let (tree, report) = import::import_walk(&load(ctx, "snmp-walk", w)?, &source);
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
        let now = env.monotonic();
        let settings = desc.node.clone();
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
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
        })
    }

    /// Bounded state (monitoring and tests).
    pub fn state(&self) -> SnmpState {
        let (tracked_sources, overlay_sources, pending_responses) = self.driver.with_engine(|e| {
            (
                e.agent.tracked_sources(),
                e.agent.overlay_sources(),
                e.agent.pending_responses(),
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
            serde_json::json!({
                "drops": e.agent.drops().snapshot(),
            })
        })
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
        self.warnings.clone()
    }

    fn serve(self: Arc<Self>, _io: BoxedIo, _ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(async { SessionEnd::reason("unsupported_transport") })
    }

    fn datagram(self: Arc<Self>, d: DatagramIn, ctx: SessionCtx) -> BoxFuture<'static, Vec<Bytes>> {
        Box::pin(self.handle(d, ctx))
    }

    fn wants_tick(&self) -> bool {
        true
    }

    fn tick(self: Arc<Self>, now: Duration, ctx: TickCtx) -> BoxFuture<'static, Vec<DatagramOut>> {
        Box::pin(async move {
            datagram::tick(
                &self.driver,
                &self.telemetry,
                now,
                &ctx,
                |ev, emitter| self.mapper.items(ev, emitter),
                telemetry::summary_payload,
            )
            .await
        })
    }

    fn shutdown(self: Arc<Self>, ctx: TickCtx) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            datagram::shutdown(
                &self.driver,
                &self.telemetry,
                &ctx,
                |ev, emitter| self.mapper.items(ev, emitter),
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
        &[Transport::Udp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        let instance = Arc::new(SnmpInstance::build(ctx)?);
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
