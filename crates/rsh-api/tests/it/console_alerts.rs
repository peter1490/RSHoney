//! The console's alert configuration in a running engine: what is written through the API is
//! loaded by the workers' alert stage from the same state store, and `enforced` follows what
//! every engine instance reports. On the in-memory doubles always; on PostgreSQL when Docker and
//! the pinned image are present (`console_alerts_on_postgres`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use http::{Method, StatusCode};
use rsh_alert::console::{REPORT_NAMESPACE, RunReport};
use rsh_api::backend::objects::{Bucket, Buckets};
use rsh_api::backend::{BackendLimits, StoreBackend};
use rsh_api::modules::detection::rules::AlertRule;
use rsh_api::modules::shared::Stored;
use rsh_api::store::Repository;
use rsh_base::{Env, TestEnv};
use rsh_core::ids::{DecoyId, SessionId};
use rsh_core::ports::ActorStateStore;
use rsh_core::{Dataset, Event, Timestamp};
use rsh_store::Secret;
use rsh_store::actor_state::{CasActorStateStore, MemoryCasActorStateStore, PgActorStateStore};
use rsh_store::config::{PostgresConfig, QueryLimits};
use rsh_store::events::MemoryEventStore;
use rsh_store::objects::{MemoryObjects, ObjectKind};
use rsh_store::state::{MemoryStateStore, PgStateStore, StateStore};
use rsh_workers::console::{ConsoleFeed, ConsoleSettings};
use rsh_workers::harness::Harness as Workers;
use rsh_workers::records::DerivedRecord;
use rsh_workers::stage::Services;
use serde_json::{Value, json};

use crate::common::{self, Harness, relaxed};
use crate::store::docker as dk;

#[path = "../../../rsh-core/tests/common/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod core_common;

const RULES: &str = "/api/v1/detection/rules";
const LOGIN: &str = "/api/v1/detection/rules/console.login";

/// The API on a state store, and what the workers need to share it.
struct World {
    h: Harness,
    state: Arc<dyn StateStore>,
    docs: Arc<dyn CasActorStateStore>,
    numbers: AtomicU64,
}

/// One workers process: its view of the console and its pipeline.
struct Instance {
    feed: ConsoleFeed,
    pipeline: Workers,
}

async fn world(state: Arc<dyn StateStore>, docs: Arc<dyn CasActorStateStore>) -> World {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 11));
    let bucket = |kind: ObjectKind| -> Arc<dyn Bucket> {
        let _ = kind;
        Arc::new(MemoryObjects::new(env.clone()))
    };
    let shared: Arc<dyn ActorStateStore> = docs.clone();
    let backend = StoreBackend::new(
        state.clone(),
        Arc::new(MemoryEventStore::new(
            env.clone(),
            QueryLimits::default(),
            10_000,
        )),
        QueryLimits::default(),
        Buckets {
            captures: bucket(ObjectKind::Capture),
            artifacts: bucket(ObjectKind::Artifact),
            samples: bucket(ObjectKind::Sample),
            profiles: bucket(ObjectKind::Profile),
        },
        env.clone(),
        BackendLimits::default(),
    )
    .with_actor_state(shared);
    World {
        h: Harness::build_on(Arc::new(backend), relaxed(), |b| b).await,
        state,
        docs,
        numbers: AtomicU64::new(1),
    }
}

impl World {
    async fn instance(&self) -> Instance {
        let feed = ConsoleFeed::new(
            self.state.clone(),
            self.docs.clone(),
            self.h.env.clone(),
            ConsoleSettings::default(),
        );
        feed.refresh().await.expect("first load");
        feed.start_reporting();
        let mut services = Services::new();
        services.insert(feed.clone());
        let pipeline = Workers::builder()
            .env(self.h.env.clone())
            .services(services)
            .stage_config("alert", json!({}))
            // One destination for alerts. Nothing listens there: delivery is the workers'
            // suite's subject, here only that the destination exists.
            .stage_config(
                "publish",
                json!({
                    "destinations": [{
                        "sink": {"webhook": {
                            "name": "soc-hook",
                            "url": "http://127.0.0.1:9/alerts",
                            "url_policy": {"allowed_schemes": ["http"]},
                            "http": {"connect_timeout_ms": 100, "request_timeout_ms": 100}
                        }},
                        "items": ["alerts"],
                        "max_tlp": "red"
                    }],
                    "delivery": {"drain_grace_ms": 100}
                }),
            )
            .start()
            .await
            .expect("pipeline");
        let instance = Instance { feed, pipeline };
        instance.reload().await;
        instance
    }

    fn det(&self) -> String {
        self.h.token("dee", &["detection"])
    }

    async fn post(&self, path: &str, body: Value) -> Value {
        let r = self.h.post(path, &self.det(), body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{path}: {}", r.text());
        r.json
    }

    /// Replaces `path` with `body` under its current entity tag.
    async fn put(&self, path: &str, body: Value) {
        let det = self.det();
        let tag = self.h.get(path, &det).await.etag();
        let r = self
            .h
            .call_with(
                Method::PUT,
                path,
                Some(&det),
                Some(body),
                &[("if-match", &tag)],
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text());
    }

    async fn enforced(&self, path: &str) -> bool {
        let r = self.h.get(path, &self.det()).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        r.json["enforced"].as_bool().expect("enforced")
    }

    fn now(&self) -> Timestamp {
        Timestamp::now(self.h.env.as_ref())
    }

    fn after(&self, secs: u64) -> Timestamp {
        self.now()
            .checked_add(Duration::from_secs(secs))
            .expect("in range")
    }

    /// An exploit-looking request from `ip` on `decoy`, now.
    fn login(&self, ip: &str, decoy: &str) -> Event {
        let mut ev: Event = core_common::sample_events()
            .into_iter()
            .find(|e| e.dataset() == Dataset::Http)
            .expect("an http sample");
        ev.rshoney.attribution = None;
        ev.rshoney.actor = None;
        ev.rshoney.novelty = None;
        ev.rshoney.session = Some(rsh_core::event::SessionBlock {
            id: Some(SessionId::generate(self.h.env.as_ref()).to_string()),
            ..Default::default()
        });
        ev.source.get_or_insert_with(Default::default).ip = Some(ip.parse().expect("address"));
        ev.decoy_mut().id = Some(decoy.to_owned());
        ev.url.get_or_insert_with(Default::default).original = Some("/remote/login".to_owned());
        ev.timestamp = self.now();
        ev.event.id = Some(format!(
            "{:032x}",
            self.numbers.fetch_add(1, Ordering::SeqCst)
        ));
        ev
    }

    fn decoy(&self) -> String {
        DecoyId::generate(self.h.env.as_ref()).to_string()
    }
}

impl Instance {
    /// What the poller and the next tick do: read the store, then apply and report.
    async fn reload(&self) {
        self.feed.refresh().await.expect("reload");
        // The tick is only queued; the checkpoint behind it covers its effects.
        self.pipeline.tick().await.expect("tick");
        self.pipeline.checkpoint().await.expect("checkpoint");
    }

    /// Ticks until `seen` says so. A report is written behind the lane, so it can reach the
    /// store after the tick that asked for it.
    async fn until(&self, what: &str, mut seen: impl AsyncFnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !seen().await {
            assert!(Instant::now() < deadline, "never seen: {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
            self.pipeline.tick().await.expect("tick");
            self.pipeline.checkpoint().await.expect("checkpoint");
        }
    }

    /// Ticks until the API says that `path` is enforced.
    async fn until_enforced(&self, world: &World, path: &str) {
        self.until(path, async || world.enforced(path).await).await;
    }

    /// Ticks until this instance's own report lists the login rule as stored: what a check
    /// that it is *not* enforced needs, to be about this instance's reload.
    async fn until_it_reports_the_rule(&self, world: &World) {
        let r = world.h.get(LOGIN, &world.det()).await;
        let stored = r.json["meta"]["revision"].as_u64().expect("revision");
        let key = format!("{}-0", self.feed.instance());
        self.until("its report of the rule", async || {
            let docs: &dyn ActorStateStore = world.docs.as_ref();
            let body = docs.get(REPORT_NAMESPACE, &key).await.expect("read");
            body.and_then(|b| serde_json::from_slice::<RunReport>(&b).ok())
                .is_some_and(|r| r.rules.get("console.login") == Some(&stored))
        })
        .await;
    }

    /// The addresses of the alerts of `rule` raised so far (the title ends with the address).
    fn alerted(&self, rule: &str) -> Vec<String> {
        self.pipeline
            .published()
            .into_iter()
            .filter_map(|(_, r)| match r {
                DerivedRecord::Alert(a) if a.rule == rule && !a.muted => {
                    a.title.rsplit(' ').next().map(str::to_owned)
                }
                _ => None,
            })
            .collect()
    }

    /// Sends a request from `ip` on `decoy`; whether `console.login` alerted on it.
    async fn alerts_on(&mut self, world: &World, ip: &str, decoy: &str) -> bool {
        let ev = world.login(ip, decoy);
        self.pipeline.send_event(&ev, "farm-1").await.expect("sent");
        self.pipeline.settle().await.expect("settled");
        self.alerted("console.login").iter().any(|a| a == ip)
    }
}

fn rule(version: u32, enabled: bool) -> Value {
    json!({"id": "console.login", "version": version, "enabled": enabled, "severity": "high",
           "title": "Login from {{source.ip}}",
           "when": {"field": "url.original", "contains": "login"},
           "dedup": {"by": ["source.ip"]}})
}

async fn scenario(state: Arc<dyn StateStore>, docs: Arc<dyn CasActorStateStore>) {
    let world = world(state, docs).await;
    let mut a = world.instance().await;
    let decoy = world.decoy();

    // A rule written through the API is not enforced until the engine has taken it.
    world.post(RULES, rule(1, true)).await;
    assert!(!world.enforced(LOGIN).await);
    a.reload().await;
    a.until_enforced(&world, LOGIN).await;
    assert!(a.alerts_on(&world, "45.33.32.1", &decoy).await);

    // Disabled, it stops.
    world.put(LOGIN, rule(2, false)).await;
    assert!(!world.enforced(LOGIN).await);
    a.reload().await;
    a.until_enforced(&world, LOGIN).await;
    assert!(!a.alerts_on(&world, "45.33.32.2", &decoy).await);
    world.put(LOGIN, rule(3, true)).await;
    a.reload().await;
    assert!(a.alerts_on(&world, "45.33.32.3", &decoy).await);

    suppression_and_window(&world, &mut a, &decoy).await;
    routes_and_lists(&world, &mut a, &decoy).await;
    routes(&world, &mut a, &decoy).await;
    refused_rule(&world, &mut a, &decoy).await;
    two_instances(&world, a).await;
}

/// A suppression applies until it expires; a maintenance window holds its decoy's alerts back.
async fn suppression_and_window(world: &World, a: &mut Instance, decoy: &str) {
    let suppressions = "/api/v1/suppressions";
    for filter in ["status:open", "login", "title:x"] {
        let r = world
            .h
            .post(
                suppressions,
                &world.det(),
                json!({"name": "n", "kind": "suppress", "filter": filter, "reason": "r",
                       "expires_at": world.after(600)}),
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{filter}: {}",
            r.text()
        );
    }
    world
        .post(
            suppressions,
            json!({"name": "scan lab", "kind": "suppress",
                   "filter": "source.ip:45.33.33.0/24 AND rule:console.*",
                   "reason": "our scanning lab", "expires_at": world.after(600)}),
        )
        .await;
    a.reload().await;
    assert!(!a.alerts_on(world, "45.33.33.1", decoy).await);
    assert!(a.alerts_on(world, "45.33.32.4", decoy).await);
    world.h.env.advance(Duration::from_secs(700));
    a.reload().await;
    assert!(a.alerts_on(world, "45.33.33.2", decoy).await);

    // A mute keeps the alert and notifies nobody: the workers publish no record for it.
    world
        .post(
            suppressions,
            json!({"name": "quiet", "kind": "mute", "filter": "source.ip:45.33.34.0/24",
                   "reason": "known", "expires_at": world.after(600)}),
        )
        .await;
    a.reload().await;
    assert!(!a.alerts_on(world, "45.33.34.1", decoy).await);

    let held = world.decoy();
    world
        .post(
            "/api/v1/detection/maintenance-windows",
            json!({"reason": "rebuild", "decoys": [held], "start": world.now(),
                   "end": world.after(600)}),
        )
        .await;
    a.reload().await;
    assert!(!a.alerts_on(world, "45.33.32.5", &held).await);
    assert!(a.alerts_on(world, "45.33.32.6", decoy).await);
}

/// A route to a destination the running engines have is taken and applied to their alerts;
/// one to anywhere else is refused.
async fn routes(world: &World, a: &mut Instance, decoy: &str) {
    let path = "/api/v1/detection/routes";
    for (name, channel) in [("nowhere", "webhook"), ("soc-hook", "chat")] {
        let r = world
            .h
            .post(
                path,
                &world.det(),
                json!({"name": name, "channel": channel, "min_severity": "low"}),
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{name}: {}",
            r.text()
        );
    }
    world
        .post(
            path,
            json!({"name": "soc-hook", "channel": "webhook", "min_severity": "low"}),
        )
        .await;
    a.reload().await;
    assert!(a.alerts_on(world, "45.33.32.8", decoy).await);
    let routed = a
        .pipeline
        .published()
        .into_iter()
        .find_map(|(_, r)| match r {
            DerivedRecord::Alert(x) if x.title.ends_with("45.33.32.8") => x.routing,
            _ => None,
        })
        .expect("routing on the record");
    assert_eq!(routed.to, ["soc-hook"]);
    assert!(routed.skip.is_empty());
}

/// Scanners and allow entries reach the workers.
async fn routes_and_lists(world: &World, a: &mut Instance, decoy: &str) {
    world
        .post(
            "/api/v1/detection/known-scanners",
            json!({"name": "acme research", "networks": ["45.33.35.0/24"], "reason": "published"}),
        )
        .await;
    let ana = world.h.token("ana", &["analyst"]);
    let r = world
        .h
        .post(
            "/api/v1/allow-list",
            &ana,
            json!({"category": "partner", "kind": "network", "value": "45.33.36.0/24",
                   "note": "partner egress"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    a.reload().await;
    a.until_enforced(world, LOGIN).await;
    let lists = a.feed.lists();
    let now = world.now().unix_millis();
    let scanner = lists
        .scanner_of("45.33.35.9".parse().expect("address"), now)
        .expect("the scanner written through the API");
    assert_eq!(scanner.name, "acme research");
    assert_eq!(
        lists.allow_of("45.33.36.9".parse().expect("address")),
        Some("partner")
    );
    assert_eq!(lists.never_blocked(now).len(), 2);
    // The engine's known-scanner list applies to it.
    assert!(!a.alerts_on(world, "45.33.35.1", decoy).await);
}

/// A stored rule the engine cannot load (written by another version, say): the last good set
/// stays, and the new one is not said to run.
async fn refused_rule(world: &World, a: &mut Instance, decoy: &str) {
    let rules = world
        .h
        .app
        .port::<dyn Repository<Stored<AlertRule>>>()
        .expect("the rules' repository");
    let mut broken = rules
        .get("console.login")
        .await
        .expect("read")
        .expect("stored")
        .value;
    broken.spec.id = "console.broken".to_owned();
    broken.spec.threshold = Some(json!({"window": "soon"}));
    rules
        .insert("console.broken", broken)
        .await
        .expect("insert");
    a.reload().await;
    a.until_enforced(world, LOGIN).await;
    assert!(
        !world
            .enforced("/api/v1/detection/rules/console.broken")
            .await,
        "the last good set stays"
    );
    assert!(a.alerts_on(world, "45.33.32.7", decoy).await);
    let stored = rules
        .get("console.broken")
        .await
        .expect("read")
        .expect("stored");
    rules
        .delete("console.broken", stored.revision)
        .await
        .expect("delete");
    a.reload().await;
}

/// With two instances, a rule is enforced only once both run it.
async fn two_instances(world: &World, a: Instance) {
    let b = world.instance().await;
    b.until_it_reports_the_rule(world).await;
    a.reload().await;
    a.until_enforced(world, LOGIN).await;
    world.put(LOGIN, rule(4, true)).await;
    a.reload().await;
    a.until_it_reports_the_rule(world).await;
    assert!(!world.enforced(LOGIN).await, "the second instance lags");
    b.reload().await;
    b.until_enforced(world, LOGIN).await;
    // A stopped instance no longer counts.
    world.put(LOGIN, rule(5, true)).await;
    a.reload().await;
    a.until_it_reports_the_rule(world).await;
    assert!(!world.enforced(LOGIN).await);
    b.pipeline.finish().await.expect("stopped");
    assert!(world.enforced(LOGIN).await);
    a.pipeline.finish().await.expect("stopped");
    assert!(!world.enforced(LOGIN).await, "nothing runs it any more");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn console_alerts_on_the_doubles() {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 12));
    scenario(
        Arc::new(MemoryStateStore::new(env.clone())),
        Arc::new(MemoryCasActorStateStore::new(env)),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn console_alerts_on_postgres() {
    let _one = dk::stack_lock().lock().await;
    let Some(pg) = dk::start(
        "console-pg",
        dk::POSTGRES_IMAGE,
        &[
            ("POSTGRES_USER", "rsh"),
            ("POSTGRES_PASSWORD", "rsh-api-test"),
            ("POSTGRES_DB", "rsh"),
        ],
        &["--memory", "384m"],
        5432,
    ) else {
        return;
    };
    let cfg = PostgresConfig {
        url: Secret::new(format!(
            "postgres://rsh:rsh-api-test@127.0.0.1:{}/rsh?sslmode=disable",
            pg.port
        )),
        max_connections: 4,
        ..PostgresConfig::default()
    };
    let config = &cfg;
    let migrated = dk::wait_until(Duration::from_secs(60), || async move {
        rsh_store::state::migrate(config).await.is_ok()
    })
    .await;
    assert!(migrated, "postgres did not start:\n{}", dk::logs(&pg));
    let env = Arc::new(TestEnv::new(common::START, 13));
    let state = Arc::new(PgStateStore::connect(&cfg, env).expect("pool"));
    let docs = Arc::new(PgActorStateStore::from_state_store(&state));
    scenario(state, docs).await;
}
