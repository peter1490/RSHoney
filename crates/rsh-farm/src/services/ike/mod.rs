//! The `ike` service: rsh-proto-ike's responder on UDP surfaces of a decoy (normally 500
//! and 4500).
//!
//! `build()` loads the service descriptor (`descriptor("ike", <profile name>)`, see
//! [`IkeServiceDescriptor`]), which names the engine persona and the vendor-identifier label
//! table and says which decoy ports carry NAT-T framing; nothing an attacker can observe is a
//! constant here (rule R1). The responder's `Authorize` requests are answered at once from the
//! persona's accounts ([`IkeAuth`]) and fed back before the datagram's answer is returned.
//!
//! The IKE surfaces of one decoy version share one responder: an initiator that floats from
//! port 500 to port 4500 (NAT traversal) continues the same exchange. Datagrams and telemetry
//! go through the same plumbing as the `snmp` service ([`crate::services::snmp::datagram`]).
//! See `src/services/snmp/README.md`, which covers both services.

pub mod telemetry;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, Transport,
};
use rsh_proto_ike::responder::SERVICE;
use rsh_proto_ike::{
    Action, IkeEvent, IkeObserver, IkePersona, Limits, Responder, ResponderConfig, VendorIdTable,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::services::{
    DatagramIn, DatagramOut, DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd,
    TickCtx,
};
use crate::shared::auth::HoneyAuth;
use crate::shared::datagram::{
    self, Aggregator, AggregatorStats, DatagramSettings, Driver, DriverStats, Engine, EventBuffer,
    Out, Step,
};
use crate::shared::descriptor::{load_text as load, parse_yaml_as_json as parse_yaml};
use crate::shared::facts::BasisName;
use telemetry::{IkeItem, Mapper};

/// Engine name in events and metrics.
pub const ENGINE: &str = "ike";
/// Authorization round trips settled for one engine call (each yields the persona's final
/// answer and discards the exchange, so more than one per call is already unusual).
const MAX_AUTHORIZATIONS: usize = 16;

/// The `ike` service descriptor: `descriptor("ike", <profile name>)`.
///
/// ```yaml
/// persona: vpn-gw-ike          # descriptor("ike-persona", …): rsh-proto-ike persona
/// vendor_ids: ike-vendor-ids   # descriptor("ike-vendor-ids", …): label table (optional)
/// nat_t_ports: [4500]          # decoy ports whose datagrams carry the non-ESP marker
/// limits: null                 # rsh-proto-ike Limits (engine defaults when null)
/// basis: exact                 # rshoney.response basis of answers (default synthetic)
/// node: { max_fold_delay_ms: 2000 }   # optional, see shared::datagram::DatagramSettings
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IkeServiceDescriptor {
    /// Name of the engine persona (`ike-persona` descriptor).
    pub persona: String,
    /// Name of the vendor-identifier label table (`ike-vendor-ids` descriptor).
    #[serde(default)]
    pub vendor_ids: Option<String>,
    /// Decoy ports whose datagrams carry the non-ESP marker (RFC 3948 framing).
    pub nat_t_ports: Vec<u16>,
    /// Engine resource bounds; the engine's defaults when absent.
    #[serde(default)]
    pub limits: Option<Limits>,
    /// Basis of answers in events.
    #[serde(default)]
    pub basis: BasisName,
    /// Node-side bounds.
    #[serde(default)]
    pub node: DatagramSettings,
}

impl IkeObserver for EventBuffer<IkeEvent> {
    fn on_event(&self, event: &IkeEvent) {
        self.push(event.clone());
    }
}

/// Verdicts on the responder's credentials, from the persona's accounts (service `ike`).
///
/// A pre-shared-key proof is a challenge–response: it is accepted when the engine verified
/// it against the key it holds for the identity (`matches_persona_key`) and that key is the
/// password of a persona account for the identity ([`HoneyAuth::accept_engine_verified`]). The
/// engine asks [`AuthPolicy::known_password`] for that key first, so a honey account's
/// password is the key the proof is checked against. Clear-text secrets go to [`HoneyAuth`].
#[derive(Clone, Debug)]
pub struct IkeAuth {
    auth: HoneyAuth,
}

impl IkeAuth {
    /// A policy over `auth`.
    pub fn new(auth: HoneyAuth) -> Self {
        Self { auth }
    }

    /// The verdict on `credential`, given whether its proof matched the engine's key.
    pub fn decide(
        &self,
        credential: &CapturedCredential,
        matches_persona_key: Option<bool>,
    ) -> AuthDecision {
        match &credential.secret {
            CapturedSecret::Plaintext { .. } | CapturedSecret::PlaintextBytes { .. } => {
                self.auth.decide(SERVICE, credential)
            }
            _ => {
                if matches_persona_key != Some(true) {
                    return AuthDecision::Reject;
                }
                self.auth.accept_engine_verified(SERVICE, credential)
            }
        }
    }
}

impl AuthPolicy for IkeAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let d = self.decide(credential, None);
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

/// The responder as the datagram driver sees it: `Authorize` actions are settled at once.
pub struct IkeEngine {
    responder: Responder,
    events: Arc<EventBuffer<IkeEvent>>,
    auth: IkeAuth,
}

impl std::fmt::Debug for IkeEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IkeEngine")
            .field("responder", &self.responder)
            .finish_non_exhaustive()
    }
}

impl IkeEngine {
    fn settle(&mut self, now: Duration, actions: Vec<Action>) -> Step<IkeItem> {
        let mut events = self.events.drain();
        let mut decisions: Vec<(usize, AuthDecision)> = Vec::new();
        let mut outs = Vec::new();
        let mut queue: VecDeque<Action> = actions.into();
        let mut settled = 0usize;
        while let Some(action) = queue.pop_front() {
            match action {
                Action::Send(d) => outs.push(Out {
                    peer: d.peer,
                    local: d.local,
                    bytes: Bytes::from(d.bytes),
                }),
                Action::Authorize(req) => {
                    if settled >= MAX_AUTHORIZATIONS {
                        continue;
                    }
                    settled += 1;
                    let at = events.iter().rposition(|e| {
                        matches!(e, IkeEvent::Credential(c)
                            if c.conn.session_id == req.conn.session_id
                                && c.credential == req.credential)
                    });
                    let matches = at.and_then(|i| match events.get(i) {
                        Some(IkeEvent::Credential(c)) => c.matches_persona_key,
                        _ => None,
                    });
                    let decision = self.auth.decide(&req.credential, matches);
                    if let Some(i) = at {
                        decisions.push((i, decision.clone()));
                    }
                    let more = self.responder.auth_decided(now, req.ticket, &decision);
                    events.extend(self.events.drain());
                    queue.extend(more);
                }
            }
        }
        let events = events
            .into_iter()
            .enumerate()
            .map(|(i, event)| IkeItem {
                decision: decisions
                    .iter()
                    .find(|(at, _)| *at == i)
                    .map(|(_, d)| d.clone()),
                event,
            })
            .collect();
        Step { outs, events }
    }
}

impl Engine for IkeEngine {
    type Event = IkeItem;

    fn datagram(
        &mut self,
        now: Duration,
        peer: SocketAddr,
        local: SocketAddr,
        bytes: &[u8],
    ) -> Step<IkeItem> {
        let actions = self.responder.handle_datagram(now, peer, local, bytes);
        self.settle(now, actions)
    }

    fn timeout(&mut self, now: Duration) -> Step<IkeItem> {
        let actions = self.responder.poll_timeout(now);
        self.settle(now, actions)
    }

    fn next_timeout(&mut self) -> Option<Duration> {
        self.responder.next_timeout()
    }

    fn pending(&self) -> usize {
        self.responder.state_sizes().pending_sends
    }
}

/// Bounded state of an instance, for monitoring and tests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IkeState {
    /// Half-open exchanges.
    pub half_open: usize,
    /// Sources the responder tracks.
    pub tracked_sources: usize,
    /// Timers armed.
    pub timers: usize,
    /// Delayed sends waiting.
    pub pending_sends: usize,
    /// Bytes the responder counted as sent (including retransmissions it could not send).
    pub engine_response_bytes: u64,
    /// Retransmissions the responder scheduled (never sent by the node).
    pub engine_retransmissions: u64,
    /// Engine events discarded because the drain buffer was full.
    pub engine_events_dropped: u64,
    /// Peers with a task waiting for a delayed answer.
    pub waiting: usize,
    /// Driver counters.
    pub driver: DriverStats,
    /// Telemetry aggregation.
    pub telemetry: AggregatorStats,
}

/// The IKE responder of one decoy version, shared by its IKE surfaces.
pub struct IkeInstance {
    profile: String,
    driver: Driver<IkeEngine>,
    telemetry: Mutex<Aggregator>,
    mapper: Mapper,
    events: Arc<EventBuffer<IkeEvent>>,
    env: Arc<dyn Env>,
    warnings: Vec<String>,
}

impl std::fmt::Debug for IkeInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IkeInstance")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

struct Loaded {
    desc: IkeServiceDescriptor,
    persona: IkePersona,
    vendor_ids: VendorIdTable,
    digest: String,
}

fn load_all(ctx: &DecoyContext<'_>) -> Result<Loaded, String> {
    let name = ctx.binding.profile.name();
    let desc_text = load(ctx, "ike", name)?;
    let desc: IkeServiceDescriptor = parse_yaml(&format!("ike/{name}"), &desc_text)?;
    desc.node
        .validate()
        .map_err(|e| format!("ike/{name}: {e}"))?;
    let what = format!("ike-persona/{}", desc.persona);
    let persona_text = load(ctx, "ike-persona", &desc.persona)?;
    let persona: IkePersona =
        serde_yaml_ng::from_str(&persona_text).map_err(|e| format!("{what}: {e}"))?;
    persona.validate().map_err(|e| format!("{what}: {e}"))?;
    let (vendor_ids, vendor_text) = match &desc.vendor_ids {
        Some(v) => {
            let text = load(ctx, "ike-vendor-ids", v)?;
            let table: VendorIdTable =
                serde_yaml_ng::from_str(&text).map_err(|e| format!("ike-vendor-ids/{v}: {e}"))?;
            (table, text)
        }
        None => (VendorIdTable::default(), String::new()),
    };
    let mut h = Sha256::new();
    for part in [
        ctx.decoy.id.to_string().as_str(),
        &ctx.binding.profile.to_string(),
        &ctx.persona.digest,
        &desc_text,
        &persona_text,
        &vendor_text,
    ] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    Ok(Loaded {
        desc,
        persona,
        vendor_ids,
        digest: hex::encode(h.finalize()),
    })
}

impl IkeInstance {
    fn build(ctx: &DecoyContext<'_>, loaded: Loaded) -> Result<Self, String> {
        let Loaded {
            desc,
            persona,
            vendor_ids,
            ..
        } = loaded;
        let what = format!("ike-persona/{}", desc.persona);
        let mut warnings = Vec::new();
        let delay = persona
            .delays
            .per_kind
            .values()
            .chain(std::iter::once(&persona.delays.default))
            .map(|r| r.max_ms.max(r.min_ms))
            .max()
            .unwrap_or(0);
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
        let served: Vec<u16> = ctx
            .binding
            .surfaces
            .iter()
            .filter(|s| s.transport == Transport::Udp && s.protocol.eq_ignore_ascii_case("ike"))
            .map(|s| s.port)
            .collect();
        for p in &desc.nat_t_ports {
            if !served.contains(p) {
                warnings.push(format!(
                    "NAT-T port {p} is not an ike surface of this profile binding: port float cannot continue there"
                ));
            }
        }
        let env = ctx.shared.env.clone();
        let events = Arc::new(EventBuffer::new(desc.node.max_engine_events));
        let auth = IkeAuth::new(ctx.auth.clone());
        let responder = Responder::new(
            Arc::new(persona),
            ResponderConfig {
                decoy_id: ctx.decoy.id.to_string(),
                nat_t_ports: desc.nat_t_ports.clone(),
                limits: desc.limits.clone().unwrap_or_default(),
                vendor_ids,
            },
            env.clone(),
            Arc::new(auth.clone()),
            events.clone(),
        )
        .map_err(|e| format!("{what}: {e}"))?;
        let now = env.monotonic();
        let settings = desc.node.clone();
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            driver: Driver::new(
                IkeEngine {
                    responder,
                    events: events.clone(),
                    auth,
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
    pub fn state(&self) -> IkeState {
        let (sizes, counters) = self
            .driver
            .with_engine(|e| (e.responder.state_sizes(), e.responder.counters().clone()));
        IkeState {
            half_open: sizes.half_open,
            tracked_sources: sizes.tracked_sources,
            timers: sizes.timers,
            pending_sends: sizes.pending_sends,
            engine_response_bytes: counters.response_bytes,
            engine_retransmissions: counters.retransmissions,
            engine_events_dropped: self.events.dropped(),
            waiting: self.driver.waiting(),
            driver: self.driver.stats(),
            telemetry: self.telemetry.lock().stats(),
        }
    }

    /// The responder's counters, as JSON (monitoring and tests).
    pub fn engine_counters(&self) -> serde_json::Value {
        self.driver.with_engine(|e| {
            serde_json::to_value(e.responder.counters()).unwrap_or(serde_json::Value::Null)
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

impl ServiceInstance for IkeInstance {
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

/// The IKE service. The IKE surfaces of a decoy version built from the same documents share
/// one instance (NAT-T port float); the service keeps weak references to find it and for
/// monitoring.
#[derive(Default)]
pub struct IkeService {
    built: Mutex<Vec<(String, Weak<IkeInstance>)>>,
}

impl std::fmt::Debug for IkeService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IkeService").finish_non_exhaustive()
    }
}

impl IkeService {
    /// A service with no instance yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The live instances built by this service.
    pub fn instances(&self) -> Vec<Arc<IkeInstance>> {
        let mut b = self.built.lock();
        b.retain(|(_, w)| w.strong_count() > 0);
        b.iter().filter_map(|(_, w)| w.upgrade()).collect()
    }
}

impl Service for IkeService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["ike"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Udp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        let loaded = load_all(ctx)?;
        let key = loaded.digest.clone();
        if let Some(live) = {
            let mut b = self.built.lock();
            b.retain(|(_, w)| w.strong_count() > 0);
            b.iter()
                .find(|(k, _)| *k == key)
                .and_then(|(_, w)| w.upgrade())
        } {
            return Ok(live);
        }
        let instance = Arc::new(IkeInstance::build(ctx, loaded)?);
        let mut b = self.built.lock();
        b.retain(|(_, w)| w.strong_count() > 0);
        b.push((key, Arc::downgrade(&instance)));
        Ok(instance)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(IkeService::new())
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
  - { username: vpn-a.example.test, password: "honey-psk", role: service, honey: true, services: [ike] }
"#,
            )
            .expect("persona"),
        )
    }

    fn proof(user: Option<&str>) -> CapturedCredential {
        CapturedCredential {
            mechanism: "ike-aggressive-psk".into(),
            username: user.map(str::to_owned),
            domain: None,
            workstation: None,
            secret: CapturedSecret::ChallengeResponse {
                scheme: "ike-aggressive-psk-initiator".into(),
                challenge: vec![1],
                response: vec![2],
                crackable: None,
            },
        }
    }

    #[test]
    fn a_proof_is_accepted_only_when_it_matched_a_honey_key() {
        let a = IkeAuth::new(auth());
        assert!(matches!(
            a.decide(&proof(Some("vpn-a.example.test")), Some(true)),
            AuthDecision::Accept { .. }
        ));
        assert_eq!(
            a.decide(&proof(Some("vpn-a.example.test")), Some(false)),
            AuthDecision::Reject
        );
        assert_eq!(
            a.decide(&proof(Some("vpn-a.example.test")), None),
            AuthDecision::Reject
        );
        // Matched a persona-table key that is no account: rejected.
        assert_eq!(
            a.decide(&proof(Some("other.example.test")), Some(true)),
            AuthDecision::Reject
        );
        assert_eq!(a.decide(&proof(None), Some(true)), AuthDecision::Reject);
        assert_eq!(
            a.known_password("ike", "vpn-a.example.test", None)
                .as_deref(),
            Some("honey-psk")
        );
    }

    #[test]
    fn descriptor_needs_the_nat_t_ports() {
        assert!(parse_yaml::<IkeServiceDescriptor>("ike", "persona: p\n").is_err());
        let d: IkeServiceDescriptor =
            parse_yaml("ike", "persona: p\nnat_t_ports: [4500]\nbasis: exact\n").expect("desc");
        assert_eq!(d.nat_t_ports, vec![4500]);
        assert!(d.limits.is_none());
    }
}
