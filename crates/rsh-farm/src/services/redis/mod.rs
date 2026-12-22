//! Redis, backed by `rsh-proto-redis`.
//!
//! One [`RedisInstance`] per surface of a decoy version. Everything the client sees comes from
//! documents named by the service descriptor `descriptor("redis", <profile name>)` (see
//! [`descriptor`] and `README.md` in this directory): the engine persona (with the decoy's
//! facts written into it), and the keyspace seed.
//!
//! * `AUTH` and `HELLO … AUTH` are decided by the decoy's honey accounts
//!   ([`HoneyAuth`](crate::shared::auth::HoneyAuth)) and become `rshoney.credential` events;
//! * every command becomes a `rshoney.db` event (secrets redacted);
//! * each actor has a bounded keyspace of its own, kept in the node's state store
//!   ([`keyspace`]);
//! * the classic attacks are captured and never carried out: the would-be file of
//!   `CONFIG SET dir/dbfilename` + `SAVE` is stored in the recording (never on the host),
//!   replication, migration and cluster targets are reported and never contacted, modules
//!   and scripts are recorded and never loaded or run ([`telemetry`]).
//!
//! The database building blocks it shares with `tds` live in [`dbcommon`] (`crate::shared`).

pub use crate::shared::dbcommon;
pub mod descriptor;
pub mod keyspace;
pub mod telemetry;

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{AuthPolicy, BoxFuture, BoxedIo, ConnInfo, Transport};
use rsh_proto_redis::keyspace::{Store, StoreLimits};
use rsh_proto_redis::{
    EndReason, PersistenceSink, RedisEvent, RedisHandler, RedisPersona, RedisSummary,
};

use self::dbcommon::{
    CredentialGuard, EventPump, label, load_descriptor, load_text, persona_with_facts,
    resolve_facts,
};
use self::descriptor::{
    CaptureLimits, DESCRIPTOR_KIND, KEPT_KIND, PERSONA_KIND, RedisDescriptor, SEED_KIND,
};
use self::keyspace::{ActorKeyspaces, LoadOutcome, SaveOutcome, now_ms};
use self::telemetry::{Bridge, SessionSink};
use crate::events::Basis;
use crate::services::{DecoyContext, Service, ServiceInstance, SessionCtx, SessionEnd};
use crate::shared::auth::HoneyAuth;

/// Engine name in events and metrics.
pub const ENGINE: &str = "redis";
/// Name of the event queue in `events_dropped` reports.
pub const EVENT_QUEUE: &str = "redis-bridge";

/// The Redis service.
#[derive(Debug, Default, Clone, Copy)]
pub struct RedisService;

impl Service for RedisService {
    fn name(&self) -> &'static str {
        ENGINE
    }

    fn protocols(&self) -> &'static [&'static str] {
        &["redis"]
    }

    fn transports(&self) -> &'static [Transport] {
        &[Transport::Tcp]
    }

    fn build(&self, ctx: &DecoyContext<'_>) -> Result<Arc<dyn ServiceInstance>, String> {
        RedisInstance::build(ctx).map(|i| Arc::new(i) as Arc<dyn ServiceInstance>)
    }
}

/// The service, for the registry.
pub fn service() -> Arc<dyn Service> {
    Arc::new(RedisService)
}

/// One built Redis surface.
pub struct RedisInstance {
    profile: String,
    persona: Arc<RedisPersona>,
    keyspaces: Arc<ActorKeyspaces>,
    auth: Arc<HoneyAuth>,
    guard: CredentialGuard,
    capture: CaptureLimits,
    basis: Basis,
    warnings: Vec<String>,
}

impl std::fmt::Debug for RedisInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisInstance")
            .field("profile", &self.profile)
            .field("keyspaces", &self.keyspaces)
            .finish_non_exhaustive()
    }
}

/// Whether some enabled account accepts `service`.
fn any_account_for(ctx: &DecoyContext<'_>, service: &str) -> bool {
    ctx.persona.persona.accounts.iter().any(|a| {
        !a.disabled
            && a.services
                .iter()
                .any(|s| s == "*" || s.eq_ignore_ascii_case(service))
    })
}

impl RedisInstance {
    /// Builds the instance for one surface. Every document is named by the descriptor; a
    /// missing one is an error naming it.
    pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String> {
        let mut warnings = Vec::new();
        let profile = ctx.binding.profile.name();
        let desc: RedisDescriptor = load_descriptor(ctx, DESCRIPTOR_KIND, profile)?;
        desc.validate()
            .map_err(|e| format!("{DESCRIPTOR_KIND}/{profile}: {e}"))?;
        let mut facts = resolve_facts(ctx, KEPT_KIND, &desc.facts)?;
        let run_id = deployment_run_id(ctx, &mut facts)?;
        let what = format!("{PERSONA_KIND}/{}", desc.persona);
        let text = load_text(ctx, PERSONA_KIND, &desc.persona)?;
        let text = persona_with_facts(&what, &text, &facts)?;
        let mut persona = RedisPersona::from_yaml(&text).map_err(|e| format!("{what}: {e}"))?;
        // What belongs to this server, not to the product: its run id (one per decoy, kept
        // across restarts; a captured persona carries the reference's) and its port.
        persona.server.run_id = run_id;
        persona.server.port = ctx.surface.port;

        let limits = StoreLimits {
            max_principals: desc.keyspace.max_actors,
            max_keys: desc.keyspace.max_keys,
            max_bytes: desc.keyspace.max_bytes,
        };
        let reference = StoreLimits {
            max_principals: 1,
            max_keys: 0,
            max_bytes: 0,
        };
        let now = ctx.shared.env.now();
        let (store, seed) = match &desc.seed {
            Some(name) => {
                let seed_text = load_text(ctx, SEED_KIND, name)?;
                let store = Store::from_yaml(&seed_text, limits, now)
                    .map_err(|e| format!("{SEED_KIND}/{name}: {e}"))?;
                let seed = Store::from_yaml(&seed_text, reference, now)
                    .map_err(|e| format!("{SEED_KIND}/{name}: {e}"))?;
                (store, seed)
            }
            None => (Store::empty(limits, now), Store::empty(reference, now)),
        };
        let keyspaces = ActorKeyspaces::new(
            Arc::new(store),
            seed,
            ctx.shared.state.clone(),
            &ctx.decoy.id.to_string(),
            persona.server.databases,
            desc.keyspace.clone(),
        );

        let auth = Arc::new(ctx.auth.clone());
        let guard = CredentialGuard::new(auth.clone(), rsh_proto_redis::SERVICE);
        let accounts = any_account_for(ctx, rsh_proto_redis::SERVICE);
        if persona.auth.required && !accounts {
            warnings.push(
                "the persona requires a password but no persona account accepts redis: every AUTH fails"
                    .into(),
            );
        }
        if !persona.auth.required && accounts && !persona.auth.users {
            warnings.push(
                "the persona has no password and no ACL users: persona accounts for redis are never used"
                    .into(),
            );
        }
        if persona.persistence.existing_dirs.is_none() {
            warnings.push(
                "the persona lists no persistence.existing_dirs: CONFIG SET dir accepts any directory"
                    .into(),
            );
        }
        Ok(Self {
            profile: ctx.binding.profile.to_string(),
            persona: Arc::new(persona),
            keyspaces: Arc::new(keyspaces),
            auth,
            guard,
            capture: desc.capture,
            basis: desc.basis.basis(),
            warnings,
        })
    }

    async fn serve_session(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> SessionEnd {
        // Arguments and previews are cut at this.
        ctx.emitter
            .engine_cuts(&[self.persona.limits.max_recorded_arg]);
        let (pump, task) = EventPump::start_storing(
            &ctx,
            self.capture.event_queue,
            self.capture.max_queued_bytes,
            EVENT_QUEUE,
        );
        let sink = SessionSink::new(
            self.capture
                .max_file_bytes
                .min(self.persona.limits.max_persist_bytes),
        );
        let bridge = Bridge {
            ctx: ctx.clone(),
            pump: pump.clone(),
            guard: self.guard.clone(),
            sink: sink.clone(),
            basis: self.basis,
        };
        let actor = ctx
            .actor
            .clone()
            .unwrap_or_else(|| format!("session:{}", ctx.conn.session_id));
        let ticket = self.keyspaces.enter(&actor, now_ms(ctx.env.as_ref())).await;
        if let LoadOutcome::Problem(p) = &ticket.load {
            bridge.service_anomaly("keyspace_not_loaded", p);
        }
        let handler = Arc::new(SessionHandler {
            instance: self.clone(),
            bridge,
            sink,
            key: ticket.key.clone(),
            scope: ticket.scope.clone(),
            cancel: ctx.cancel.clone(),
        });
        let result = rsh_proto_redis::serve_connection(
            io,
            ctx.emitter.conn(),
            self.persona.clone(),
            handler.clone() as Arc<dyn RedisHandler>,
            ctx.env.clone(),
        )
        .await;
        if let SaveOutcome::Problem(p) = self
            .keyspaces
            .leave(&ticket, now_ms(ctx.env.as_ref()))
            .await
        {
            handler.bridge.service_anomaly("keyspace_not_saved", &p);
        }
        drop(handler);
        pump.finish(task).await;
        match result {
            Ok(summary) => SessionEnd {
                close_reason: close_reason(&summary, ctx.cancel.is_cancelled()),
                tls_upgraded: false,
            },
            Err(e) => {
                tracing::warn!(error = %e, "Redis persona refused at session start");
                SessionEnd::reason("engine_error")
            }
        }
    }
}

/// Name of the run-id fact.
pub const RUN_ID_FACT: &str = "run_id";

/// The decoy's run id: the descriptor's `run_id` fact when it names one, else 20 random
/// bytes in hex generated once per decoy and kept across restarts (the same storage as a
/// `run_id: { kept: { octets: 20 } }` fact), so the run id is the decoy's whatever the
/// persona says. Added to `facts` for `${fact:run_id}` placeholders.
fn deployment_run_id(
    ctx: &DecoyContext<'_>,
    facts: &mut std::collections::BTreeMap<String, String>,
) -> Result<String, String> {
    if let Some(v) = facts.get(RUN_ID_FACT) {
        return Ok(v.clone());
    }
    let implicit = std::collections::BTreeMap::from([(
        RUN_ID_FACT.to_owned(),
        crate::shared::facts::FactSource::Kept { octets: 20 },
    )]);
    let v = resolve_facts(ctx, KEPT_KIND, &implicit)?
        .remove(RUN_ID_FACT)
        .ok_or_else(|| "run id: no value".to_owned())?;
    facts.insert(RUN_ID_FACT.to_owned(), v.clone());
    Ok(v)
}

/// The close reason of a summary (`client_closed`, `quit`, `idle_timeout`…); a server
/// shutdown the node asked for is `cancelled`.
fn close_reason(summary: &RedisSummary, cancelled: bool) -> String {
    match &summary.end_reason {
        EndReason::ServerShutdown if cancelled => "cancelled".to_owned(),
        EndReason::Io { .. } => "io_error".to_owned(),
        other => label(other, "reason"),
    }
}

/// The engine's view of one session.
struct SessionHandler {
    instance: Arc<RedisInstance>,
    bridge: Bridge,
    sink: SessionSink,
    key: String,
    /// Scope of the actor's server-wide state (stable across its sessions).
    scope: String,
    cancel: tokio_util::sync::CancellationToken,
}

impl RedisHandler for SessionHandler {
    fn on_event(&self, _conn: &ConnInfo, event: &RedisEvent) {
        self.bridge.on_event(event);
    }

    fn on_credential(&self, _conn: &ConnInfo, event: &RedisEvent) -> bool {
        self.bridge.on_event(event)
    }

    fn wait_for_room(&self) -> BoxFuture<'_, ()> {
        let bound = Duration::from_millis(self.instance.capture.credential_wait_ms);
        Box::pin(self.bridge.pump.room(bound))
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.instance.auth.as_ref()
    }

    fn store(&self) -> &Store {
        self.instance.keyspaces.store()
    }

    fn persistence_sink(&self) -> &dyn PersistenceSink {
        &self.sink
    }

    fn principal_key(&self, _conn: &ConnInfo, _principal: Option<&str>) -> String {
        // One keyspace per actor, whoever it authenticates as (Redis users share a keyspace).
        self.key.clone()
    }

    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        let t = self.cancel.clone();
        Box::pin(async move { t.cancelled_owned().await })
    }

    fn shared_state(&self) -> &dyn rsh_proto_redis::state::SharedState {
        // The engine store's state, bounded by `keyspace.max_actors` scopes; the actor's scope
        // is loaded from and saved to the node's state store with its keyspace.
        self.instance.keyspaces.store().shared_state()
    }

    fn state_scope(&self, _conn: &ConnInfo, _principal: Option<&str>) -> String {
        // One server-wide state per actor, kept across its connections.
        self.scope.clone()
    }
}

impl ServiceInstance for RedisInstance {
    fn profile(&self) -> Option<String> {
        Some(self.profile.clone())
    }

    fn warnings(&self) -> Vec<String> {
        self.warnings.clone()
    }

    fn serve(self: Arc<Self>, io: BoxedIo, ctx: SessionCtx) -> BoxFuture<'static, SessionEnd> {
        Box::pin(self.serve_session(io, ctx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_redis_over_tcp() {
        let s = service();
        assert_eq!(s.name(), ENGINE);
        assert_eq!(s.protocols(), &["redis"]);
        assert_eq!(s.transports(), &[Transport::Tcp]);
    }

    #[test]
    fn close_reasons() {
        let mut s = RedisSummary {
            end_reason: EndReason::ServerShutdown,
            protocol: 2,
            authenticated: false,
            user: None,
            principal: None,
            client_name: None,
            lib_name: None,
            lib_ver: None,
            credentials: 0,
            commands: 0,
            inline_commands: 0,
            pipelined_commands: 0,
            misses: 0,
            errors: 0,
            abuse_events: 0,
            bytes_in: 0,
            bytes_out: 0,
            peak_buffered: 0,
            duration_ms: 0,
        };
        assert_eq!(close_reason(&s, true), "cancelled");
        assert_eq!(close_reason(&s, false), "server_shutdown");
        s.end_reason = EndReason::Quit;
        assert_eq!(close_reason(&s, false), "quit");
        s.end_reason = EndReason::Io {
            message: "x".into(),
        };
        assert_eq!(close_reason(&s, false), "io_error");
    }
}
