//! The console's lists and routes in the stages: an allow-listed address never reaches a
//! blocking feed, whenever the entry was written; a known scanner is labelled; a destination
//! with a notification route gets what the route asks for. The records are written here as
//! rsh-api writes them (rsh-api's own suite checks that what it writes is what is read). The
//! store is in memory, and also PostgreSQL for the allow-list when Docker and the pinned image
//! are present.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;

use rsh_alert::console::{REPORT_NAMESPACE, RunReport};
use rsh_base::{BoxFuture, Env, TestEnv};
use rsh_core::ports::{ActorStateStore, PortError};
use rsh_core::{Dataset, Event};
use rsh_store::actor_state::{
    ActorStateLimits, CasActorStateStore, CasOutcome, MemoryCasActorStateStore, PgActorStateStore,
    StateEntry,
};
use rsh_store::config::PostgresConfig;
use rsh_store::state::model::{Setting, kind};
use rsh_store::state::{
    MemoryStateStore, PgStateStore, StateStore, StateStoreExt, api_collection_range,
};
use rsh_store::{Secret, StoreResult};
use rsh_workers::console::{ConsoleFeed, ConsoleSettings};
use rsh_workers::harness::Harness;
use rsh_workers::records::DerivedRecord;
use rsh_workers::stage::Services;
use rsh_workers::state::MemoryStateBackend;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::stage_alert_support as sa;
use crate::stage_publish_support as sp;
use crate::support::{self, docker};

const FARM: &str = "farm-1";

struct Console {
    state: Arc<dyn StateStore>,
    docs: Arc<dyn CasActorStateStore>,
    feed: ConsoleFeed,
}

fn console(env: &Arc<TestEnv>) -> Console {
    let clock: Arc<dyn Env> = env.clone();
    console_on(
        env,
        Arc::new(MemoryStateStore::new(clock.clone())),
        Arc::new(MemoryCasActorStateStore::new(clock)),
    )
}

fn console_on(
    env: &Arc<TestEnv>,
    state: Arc<dyn StateStore>,
    docs: Arc<dyn CasActorStateStore>,
) -> Console {
    let clock: Arc<dyn Env> = env.clone();
    let feed = ConsoleFeed::new(
        state.clone(),
        docs.clone(),
        clock,
        ConsoleSettings::default(),
    );
    Console { state, docs, feed }
}

impl Console {
    /// Writes the `n`th record of `collection`, in the API's layout.
    async fn write(&self, collection: &str, n: u128, value: Value) {
        let id = Uuid::from_u128(api_collection_range(collection).0.as_u128() + n);
        let row = Setting {
            id: rsh_core::ids::Id::<kind::Setting>::from_uuid(id).expect("uuid v7"),
            key: format!("api/{collection}/r{n}"),
            value,
        };
        self.state
            .create("system:test", &row)
            .await
            .expect("written");
    }

    /// Deletes the `n`th record of `collection`.
    async fn remove(&self, collection: &str, n: u128) {
        let id = Uuid::from_u128(api_collection_range(collection).0.as_u128() + n);
        let id = rsh_core::ids::Id::<kind::Setting>::from_uuid(id).expect("uuid v7");
        let row = self
            .state
            .get::<Setting>(id)
            .await
            .expect("read")
            .expect("stored");
        self.state
            .delete::<Setting>("system:test", id, row.meta.revision)
            .await
            .expect("deleted");
    }

    async fn allow(&self, n: u128, network: &str) {
        self.write(
            "allow_entry",
            n,
            json!({"category": "partner", "kind": "network", "value": network}),
        )
        .await;
    }

    fn services(&self) -> Services {
        Services::new().with(self.feed.clone())
    }
}

fn http(sid: &str, ip: &str, decoy: &str, secs: i64, n: u64) -> Event {
    support::readdress(support::sample(Dataset::Http), sid, ip, decoy, secs, n)
}

/// `(decision, reason)` of every publication record.
fn decisions(h: &Harness) -> Vec<(String, String)> {
    h.derived()
        .into_iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Publication(p) => {
                let v = serde_json::to_value(p).expect("record");
                Some((
                    v["decision"].as_str().unwrap_or_default().to_owned(),
                    v["reason"].as_str().unwrap_or_default().to_owned(),
                ))
            }
            _ => None,
        })
        .collect()
}

/// Ticks until `done`, the clock moving so that delivery retries fall due.
async fn until(h: &Harness, env: &TestEnv, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        env.advance(Duration::from_millis(500));
        h.tick().await.expect("tick");
        h.checkpoint().await.expect("checkpoint");
        if done() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "not reached; decisions: {:#?}",
            decisions(h)
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn published(rx: &sp::Receiver) -> Vec<String> {
    rx.items()
        .iter()
        .filter_map(|i| i["entry"]["indicator"]["value"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_listed_address_is_never_published() {
    let env = support::test_env(520);
    let console = console(&env);
    allow_list_before_publish(env, console).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_listed_address_is_never_published_on_postgres() {
    let _one = docker::stack_lock().lock().await;
    if !docker::image_present(docker::POSTGRES_IMAGE) {
        eprintln!("rsh-workers: the PostgreSQL image is not present; skipping");
        return;
    }
    let Some(pg) = docker::Container::start(
        "console-pg",
        docker::POSTGRES_IMAGE,
        &[
            ("POSTGRES_USER", "rsh"),
            ("POSTGRES_PASSWORD", "rsh-workers-console"),
            ("POSTGRES_DB", "rsh"),
        ],
        &["--memory", "256m"],
        5432,
    ) else {
        return;
    };
    let cfg = PostgresConfig {
        url: Secret::new(format!(
            "postgres://rsh:rsh-workers-console@127.0.0.1:{}/rsh?sslmode=disable",
            pg.port
        )),
        max_connections: 4,
        ..PostgresConfig::default()
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while rsh_store::state::migrate(&cfg).await.is_err() {
        assert!(Instant::now() < deadline, "postgres:\n{}", pg.logs());
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let env = support::test_env(525);
    let state = Arc::new(PgStateStore::connect(&cfg, env.clone()).expect("pool"));
    let docs = Arc::new(PgActorStateStore::from_state_store(&state));
    let console = console_on(&env, state, docs);
    allow_list_before_publish(env, console).await;
}

async fn allow_list_before_publish(env: Arc<TestEnv>, console: Console) {
    let rx = sp::Receiver::start().await;
    let script = sp::script();
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    for (n, ip) in [(1, "198.18.7.1"), (2, "198.18.8.1"), (3, "198.18.9.1")] {
        script.lock().insert(
            sp::event_id(n),
            vec![sp::indicator("ipv4", ip, 0.9, &[&sid])],
        );
    }
    console.allow(1, "198.18.7.0/24").await;
    console.feed.refresh().await.expect("read");
    let mut h = Harness::builder()
        .env(env.clone())
        .registry(sp::registry(script.clone()))
        .services(console.services())
        .stage_config(
            "publish",
            sp::config(
                vec![sp::webhook("feed", &rx.url(), &["indicators"], "green")],
                json!({}),
            ),
        )
        .start()
        .await
        .expect("pipeline");

    // Listed before it was proposed.
    for (n, ip) in [(1, "198.18.7.1"), (2, "198.18.8.1")] {
        h.send_event(&http(&sid, ip, &decoy, n as i64, n), FARM)
            .await
            .expect("sent");
    }
    h.settle().await.expect("settled");
    until(&h, &env, || !published(&rx).is_empty()).await;
    assert_eq!(published(&rx), ["198.18.8.1"]);
    assert!(
        decisions(&h)
            .iter()
            .any(|(d, r)| d == "refused" && r.contains("allow_listed")),
        "{:?}",
        decisions(&h)
    );

    // Listed while it waits for a destination that is down: withdrawn, never sent.
    rx.set_up(false);
    h.send_event(&http(&sid, "198.18.9.1", &decoy, 3, 3), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || rx.attempts() > 1).await;
    let refused = |h: &Harness| {
        decisions(h)
            .iter()
            .filter(|(_, r)| r == "feed_allow_listed")
            .count()
    };
    let before = refused(&h);
    console.allow(2, "198.18.9.0/24").await;
    console.feed.refresh().await.expect("reload");
    until(&h, &env, || refused(&h) > before).await;
    rx.set_up(true);
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 20
    })
    .await;
    assert_eq!(published(&rx), ["198.18.8.1"]);
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_published_while_the_console_cannot_be_read() {
    let env = support::test_env(521);
    let console = console(&env);
    let rx = sp::Receiver::start().await;
    let script = sp::script();
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    script.lock().insert(
        sp::event_id(1),
        vec![sp::indicator("ipv4", "198.18.10.1", 0.9, &[&sid])],
    );
    // Never loaded: the lists are not known, so nothing can be said not to be on them.
    let mut h = Harness::builder()
        .env(env.clone())
        .registry(sp::registry(script.clone()))
        .services(console.services())
        .stage_config(
            "publish",
            sp::config(
                vec![sp::webhook("feed", &rx.url(), &["indicators"], "green")],
                json!({}),
            ),
        )
        .start()
        .await
        .expect("pipeline");
    h.send_event(&http(&sid, "198.18.10.1", &decoy, 1, 1), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    assert!(
        decisions(&h)
            .iter()
            .any(|(_, r)| r == "console_lists_unavailable"),
        "{:?}",
        decisions(&h)
    );
    assert!(published(&rx).is_empty());
    h.finish().await.expect("stopped");
}

/// A pipeline publishing indicators to the webhook destination `dest`.
async fn publishing(
    env: &Arc<TestEnv>,
    console: &Console,
    script: &sp::Script,
    state: &MemoryStateBackend,
    dest: Value,
    checkpoint_interval_ms: u64,
) -> Harness {
    Harness::builder()
        .env(env.clone())
        .registry(sp::registry(script.clone()))
        .services(console.services())
        .state(state.clone())
        .stage_config("publish", sp::config(vec![dest], json!({})))
        .configure(|c| {
            c.checkpoint_interval_ms = checkpoint_interval_ms;
            c.tick_interval_ms = 0;
        })
        .start()
        .await
        .expect("pipeline")
}

fn refused_as_listed(h: &Harness) -> usize {
    decisions(h)
        .iter()
        .filter(|(_, r)| r == "feed_allow_listed")
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_listed_between_two_attempts_is_not_retried() {
    let env = support::test_env(526);
    let console = console(&env);
    console.feed.refresh().await.expect("read");
    let rx = sp::Receiver::start().await;
    let script = sp::script();
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    script.lock().insert(
        sp::event_id(1),
        vec![sp::indicator("ipv4", "198.18.12.1", 0.9, &[&sid])],
    );
    // The default lane: the delivery engine retries the same batch by itself, 8 times over
    // about two minutes.
    let mut dest = sp::webhook("feed", &rx.url(), &["indicators"], "green");
    dest.as_object_mut().expect("object").remove("lane");
    let state = MemoryStateBackend::new();
    let mut h = publishing(&env, &console, &script, &state, dest, 50).await;
    rx.set_up(false);
    h.send_event(&http(&sid, "198.18.12.1", &decoy, 1, 1), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || rx.attempts() >= 1).await;
    console.allow(1, "198.18.12.0/24").await;
    console.feed.refresh().await.expect("reload");
    rx.set_up(true);
    until(&h, &env, || {
        refused_as_listed(&h) > 0 || !published(&rx).is_empty()
    })
    .await;
    assert!(published(&rx).is_empty(), "{:?}", published(&rx));
    assert_eq!(rx.attempts(), 1);
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_restored_is_sent_before_the_lists_are_read() {
    let env = support::test_env(527);
    let console = console(&env);
    console.feed.refresh().await.expect("read");
    // Killing a run does not take back a request already on the wire: the run that is killed
    // gets its own receiver, which stays down.
    let (down, rx) = (sp::Receiver::start().await, sp::Receiver::start().await);
    down.set_up(false);
    let script = sp::script();
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    for (n, ip) in [(1, "198.18.13.1"), (2, "198.18.14.1")] {
        script.lock().insert(
            sp::event_id(n),
            vec![sp::indicator("ipv4", ip, 0.9, &[&sid])],
        );
    }
    let state = MemoryStateBackend::new();
    let dest = |url: String| sp::webhook("feed", &url, &["indicators"], "green");
    let mut h = publishing(&env, &console, &script, &state, dest(down.url()), 50).await;
    for (n, ip) in [(1, "198.18.13.1"), (2, "198.18.14.1")] {
        h.send_event(&http(&sid, ip, &decoy, n as i64, n), FARM)
            .await
            .expect("sent");
    }
    h.settle().await.expect("settled");
    until(&h, &env, || down.attempts() >= 2).await;
    h.kill().await;

    // One of the two is listed while the worker is down, and the next run cannot read the
    // console yet.
    console.allow(1, "198.18.13.0/24").await;
    let unread = console_on(&env, console.state.clone(), console.docs.clone());
    let h = publishing(&env, &unread, &script, &state, dest(rx.url()), 50).await;
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 30
    })
    .await;
    assert!(published(&rx).is_empty(), "{:?}", published(&rx));

    unread.feed.refresh().await.expect("read at last");
    until(&h, &env, || {
        !published(&rx).is_empty() && refused_as_listed(&h) > 0
    })
    .await;
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 10
    })
    .await;
    assert_eq!(published(&rx), ["198.18.14.1"]);
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_queue_is_judged_again_when_a_checkpoint_commits() {
    let env = support::test_env(528);
    let console = console(&env);
    console.feed.refresh().await.expect("read");
    let rx = sp::Receiver::start().await;
    let script = sp::script();
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    script.lock().insert(
        sp::event_id(1),
        vec![sp::indicator("ipv4", "198.18.15.1", 0.9, &[&sid])],
    );
    let state = MemoryStateBackend::new();
    let dest = sp::webhook("feed", &rx.url(), &["indicators"], "green");
    // No checkpoint and no tick until the test asks: what is accepted stays staged.
    let mut h = publishing(&env, &console, &script, &state, dest, 600_000).await;
    h.send_event(&http(&sid, "198.18.15.1", &decoy, 1, 1), FARM)
        .await
        .expect("sent");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !decisions(&h).iter().any(|(d, _)| d == "accepted") {
        assert!(Instant::now() < deadline, "{:?}", decisions(&h));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    console.allow(1, "198.18.15.0/24").await;
    console.feed.refresh().await.expect("reload");
    // The checkpoint alone, with no item or tick before it to take the new lists up.
    h.checkpoint().await.expect("checkpoint");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(published(&rx).is_empty(), "{:?}", published(&rx));
    assert_eq!(rx.attempts(), 0);
    until(&h, &env, || refused_as_listed(&h) > 0).await;
    assert_eq!(rx.attempts(), 0);
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_known_scanner_of_the_console_is_labelled() {
    let env = support::test_env(522);
    let console = console(&env);
    console
        .write(
            "known_scanner",
            1,
            json!({"spec": {"name": "acme research", "networks": ["198.18.11.0/24"],
                            "reason": "published"}}),
        )
        .await;
    console.feed.refresh().await.expect("read");
    let mut h = Harness::builder()
        .env(env.clone())
        .services(console.services())
        .start()
        .await
        .expect("pipeline");
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    h.send_event(&http(&sid, "198.18.11.9", &decoy, 1, 1), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    let stored = h.stored_events();
    let event = serde_json::to_value(&stored.first().expect("stored").1).expect("event");
    assert_eq!(
        event["rshoney"]["pipeline"]["source"]["known_scanner"], "acme research",
        "{event:#}"
    );
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_allow_list_suppresses_no_alert() {
    let env = support::test_env(529);
    let console = console(&env);
    // Everything allow-listed as a research scanner: who may publish may write this, and it
    // must not be a way to silence alerts.
    console
        .write(
            "allow_entry",
            1,
            json!({"category": "research_scanner", "kind": "network", "value": "0.0.0.0/0"}),
        )
        .await;
    console
        .write(
            "known_scanner",
            1,
            json!({"spec": {"name": "acme research", "networks": ["198.18.21.0/24"],
                            "reason": "published"}}),
        )
        .await;
    console.feed.refresh().await.expect("read");
    let mut h = Harness::builder()
        .env(env.clone())
        .registry(sa::registry())
        .services(console.services())
        .stage_config("alert", sa::config(json!({})))
        .start()
        .await
        .expect("pipeline");
    let trip = |ip: &str, n: u64| {
        let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
        sa::inject(
            sa::event(Dataset::Http, &sid, ip, &decoy, n as i64, n),
            json!({"trip": format!("tok_{n}")}),
        )
    };
    h.send_event(&trip("198.18.20.1", 1), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    let records = h.derived();
    assert_eq!(
        sa::of_rule(&records, "high.honeytoken-trip").len(),
        1,
        "{:#?}",
        sa::alerts(&records)
    );
    assert!(sa::of_rule(&records, "info.research-scanner").is_empty());
    // A known scanner, which only who may write detections can declare, is still collapsed.
    h.send_event(&trip("198.18.21.1", 2), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    let records = h.derived();
    assert_eq!(
        sa::of_rule(&records, "high.honeytoken-trip").len(),
        1,
        "{:#?}",
        sa::alerts(&records)
    );
    assert_eq!(sa::of_rule(&records, "info.research-scanner").len(), 1);
    h.finish().await.expect("stopped");
}

/// The documents of a store that has stopped answering writes of reports.
struct Stuck {
    inner: MemoryCasActorStateStore,
    writes: AtomicUsize,
}

impl ActorStateStore for Stuck {
    fn get<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        self.inner.get(ns, key)
    }
    fn put<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if ns == REPORT_NAMESPACE {
            self.writes.fetch_add(1, Ordering::SeqCst);
            return Box::pin(std::future::pending());
        }
        self.inner.put(ns, key, value, ttl)
    }
    fn delete<'a>(&'a self, ns: &'a str, key: &'a str) -> BoxFuture<'a, Result<bool, PortError>> {
        self.inner.delete(ns, key)
    }
    fn keys<'a>(
        &'a self,
        ns: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<String>, PortError>> {
        self.inner.keys(ns, limit)
    }
}

impl CasActorStateStore for Stuck {
    fn get_entry<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<StateEntry>>> {
        self.inner.get_entry(ns, key)
    }
    fn compare_and_set<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
        expected: Option<i64>,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, StoreResult<CasOutcome>> {
        self.inner.compare_and_set(ns, key, expected, value, ttl)
    }
    fn compare_and_delete<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
        expected: i64,
    ) -> BoxFuture<'a, StoreResult<CasOutcome>> {
        self.inner.compare_and_delete(ns, key, expected)
    }
    fn keys_after<'a>(
        &'a self,
        ns: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        self.inner.keys_after(ns, after, limit)
    }
    fn purge_expired(&self, limit: usize) -> BoxFuture<'_, StoreResult<u64>> {
        self.inner.purge_expired(limit)
    }
    fn limits(&self) -> ActorStateLimits {
        self.inner.limits()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_that_hangs_is_not_waited_for_by_each_item() {
    let env = support::test_env(530);
    let clock: Arc<dyn Env> = env.clone();
    let stuck = Arc::new(Stuck {
        inner: MemoryCasActorStateStore::new(clock.clone()),
        writes: AtomicUsize::new(0),
    });
    let console = console_on(&env, Arc::new(MemoryStateStore::new(clock)), stuck.clone());
    console.feed.refresh().await.expect("read");
    console.feed.start_reporting();
    let mut h = Harness::builder()
        .env(env.clone())
        .registry(sa::registry())
        .services(console.services())
        .stage_config("alert", sa::config(json!({})))
        .start()
        .await
        .expect("pipeline");
    let decoy = support::decoy_id(&env);
    for n in 1..=4 {
        let sid = support::session_id(&env);
        h.send_event(&http(&sid, "192.0.2.10", &decoy, n as i64, n), FARM)
            .await
            .expect("sent");
        h.settle().await.expect("settled");
    }
    // One attempt for what changed, not one per item: the next is due an interval later.
    assert_eq!(stuck.writes.load(Ordering::SeqCst), 1);
    h.finish().await.expect("stopped");
}

/// A pipeline with the alert stage on the illustrative rules and two destinations of alerts.
async fn routed(
    env: &Arc<TestEnv>,
    console: &Console,
    hook: &sp::Receiver,
    all: &sp::Receiver,
) -> Harness {
    routed_with(env, console, hook, all, json!({})).await
}

async fn routed_with(
    env: &Arc<TestEnv>,
    console: &Console,
    hook: &sp::Receiver,
    all: &sp::Receiver,
    alert: Value,
) -> Harness {
    console.feed.refresh().await.expect("read");
    Harness::builder()
        .env(env.clone())
        .registry(sa::registry())
        .services(console.services())
        .stage_config("alert", sa::config(alert))
        .stage_config(
            "publish",
            sp::config(
                vec![
                    sp::webhook("soc-hook", &hook.url(), &["alerts"], "red"),
                    sp::webhook("all", &all.url(), &["alerts"], "red"),
                ],
                json!({}),
            ),
        )
        .start()
        .await
        .expect("pipeline")
}

/// How many of the received items are about `rule`.
fn about(rx: &sp::Receiver, rule: &str) -> usize {
    rx.items()
        .iter()
        .filter(|i| i.to_string().contains(rule))
        .count()
}

/// What the alert lane last reported; `None` until a report has reached the store.
async fn report(console: &Console) -> Option<RunReport> {
    let key = format!("{}-0", console.feed.instance());
    let docs: &dyn ActorStateStore = console.docs.as_ref();
    let body = docs.get(REPORT_NAMESPACE, &key).await.expect("read")?;
    Some(serde_json::from_slice(&body).expect("report"))
}

const INTERNAL: &str = "crit.internal-decoy";
const TOKEN: &str = "crit.honeytoken-production";

/// [`routed_with`] on a state backend, so that a second run restores what the first kept.
/// The console is left as it is: read or not.
async fn routed_on(
    env: &Arc<TestEnv>,
    console: &Console,
    hook: &sp::Receiver,
    all: &sp::Receiver,
    state: &MemoryStateBackend,
    alert: Value,
) -> Harness {
    Harness::builder()
        .env(env.clone())
        .registry(sa::registry())
        .services(console.services())
        .state(state.clone())
        .stage_config("alert", sa::config(alert))
        .stage_config(
            "publish",
            sp::config(
                vec![
                    sp::webhook("soc-hook", &hook.url(), &["alerts"], "red"),
                    sp::webhook("all", &all.url(), &["alerts"], "red"),
                ],
                json!({}),
            ),
        )
        .configure(|c| {
            c.checkpoint_interval_ms = 50;
            c.tick_interval_ms = 0;
        })
        .start()
        .await
        .expect("pipeline")
}

/// A console rule that opens one alert for each source of HTTP events.
async fn probe_rule(console: &Console) {
    console
        .write(
            "alert_rule",
            1,
            json!({"spec": {"id": "r1", "version": 1, "severity": "medium",
                            "title": "console probe {{source.ip}}",
                            "when": {"field": "event.dataset", "eq": "rshoney.http"},
                            "dedup": {"by": ["source.ip"]}}}),
        )
        .await;
}

/// A record the engine cannot take: the console's set is refused as a whole.
async fn unreadable_rule(console: &Console) {
    console
        .write("alert_rule", 3, json!({"spec": {"id": "somebody-else"}}))
        .await;
}

/// Ticks until the alert lane reports the console's set as refused.
async fn until_refused(h: &Harness, env: &TestEnv, console: &Console) {
    for _ in 0..400 {
        h.tick().await.expect("tick");
        env.advance(Duration::from_secs(1));
        if report(console).await.and_then(|r| r.refused).is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never refused: {:?}", report(console).await);
}

/// The actions of the alert records about `rule`.
fn actions_about(h: &Harness, rule: &str) -> Vec<String> {
    h.derived()
        .into_iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Alert(a) if a.rule == rule => serde_json::to_value(a.action)
                .ok()?
                .as_str()
                .map(str::to_owned),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_set_stays_in_force_across_a_restart() {
    let env = support::test_env(536);
    let console = console(&env);
    probe_rule(&console).await;
    console
        .write(
            "notification_route",
            2,
            json!({"spec": {"name": "soc-hook", "channel": "webhook", "min_severity": "low",
                            "enabled": false}}),
        )
        .await;
    console.feed.refresh().await.expect("read");
    console.feed.start_reporting();
    let (hook, all) = (sp::Receiver::start().await, sp::Receiver::start().await);
    let state = MemoryStateBackend::new();
    let mut h = routed_on(&env, &console, &hook, &all, &state, json!({})).await;
    let decoy = support::decoy_id(&env);
    let touch = |ip: &str, sid: &str, secs: i64, n: u64| {
        sa::internal(sa::event(Dataset::Http, sid, ip, &decoy, secs, n))
    };
    let sid = support::session_id(&env);
    h.send_event(&touch("192.0.2.10", &sid, 1, 1), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || about(&all, "console probe 192.0.2.10") > 0).await;

    unreadable_rule(&console).await;
    console.feed.refresh().await.expect("read");
    until_refused(&h, &env, &console).await;
    h.finish().await.expect("stopped");

    // The next run finds the console's set still refused.
    let restarted = console_on(&env, console.state.clone(), console.docs.clone());
    restarted.feed.refresh().await.expect("read");
    restarted.feed.start_reporting();
    let mut h = routed_on(&env, &restarted, &hook, &all, &state, json!({})).await;
    let other = support::session_id(&env);
    h.send_event(&touch("192.0.2.11", &other, 2, 2), FARM)
        .await
        .expect("sent");
    h.send_event(&touch("192.0.2.10", &sid, 3, 3), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || about(&all, "console probe 192.0.2.11") > 0).await;
    until_refused(&h, &env, &restarted).await;
    // The rule is still run, its open alert is neither closed nor opened again, and the
    // disabled route's destination still gets nothing.
    assert_eq!(about(&all, "console probe 192.0.2.10"), 1, "{}", all.text());
    assert!(
        !actions_about(&h, "r1").iter().any(|a| a == "closed"),
        "{:?}",
        actions_about(&h, "r1")
    );
    assert!(hook.items().is_empty(), "{}", hook.text());
    let said = report(&restarted).await.expect("reported");
    assert!(said.rules.contains_key("r1"), "{said:?}");
    h.finish().await.expect("stopped");
}

/// Sends an internal decoy touch from `ip` and waits for the files' own alert of it, so that
/// every rule has had its say on the event.
async fn touched(h: &mut Harness, env: &TestEnv, all: &sp::Receiver, ip: &str, n: u64) {
    let before = about(all, "Internal decoy");
    let (sid, decoy) = (support::session_id(env), support::decoy_id(env));
    let touch = sa::internal(sa::event(Dataset::Http, &sid, ip, &decoy, n as i64, n));
    h.send_event(&touch, FARM).await.expect("sent");
    h.settle().await.expect("settled");
    until(h, env, || about(all, "Internal decoy") > before).await;
    let mut rounds = 0;
    until(h, env, || {
        rounds += 1;
        rounds > 10
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_console_switched_off_runs_nothing_it_had_before() {
    let env = support::test_env(538);
    let console = console(&env);
    probe_rule(&console).await;
    console.feed.refresh().await.expect("read");
    let (hook, all) = (sp::Receiver::start().await, sp::Receiver::start().await);
    let state = MemoryStateBackend::new();
    let mut h = routed_on(&env, &console, &hook, &all, &state, json!({})).await;
    touched(&mut h, &env, &all, "192.0.2.10", 1).await;
    assert_eq!(about(&all, "console probe 192.0.2.10"), 1, "{}", all.text());
    h.finish().await.expect("stopped");

    // Switched off: the checkpoint's set is not run.
    let off = Console {
        state: console.state.clone(),
        docs: console.docs.clone(),
        feed: ConsoleFeed::new(
            console.state.clone(),
            console.docs.clone(),
            env.clone(),
            ConsoleSettings {
                enabled: false,
                ..ConsoleSettings::default()
            },
        ),
    };
    let mut h = routed_on(&env, &off, &hook, &all, &state, json!({})).await;
    touched(&mut h, &env, &all, "192.0.2.11", 2).await;
    assert_eq!(about(&all, "console probe 192.0.2.11"), 0, "{}", all.text());
    h.finish().await.expect("stopped");

    // Nor kept: on again, with the store's set refused, there is none from before.
    unreadable_rule(&console).await;
    let on = console_on(&env, console.state.clone(), console.docs.clone());
    on.feed.refresh().await.expect("read");
    let mut h = routed_on(&env, &on, &hook, &all, &state, json!({})).await;
    touched(&mut h, &env, &all, "192.0.2.12", 3).await;
    assert_eq!(about(&all, "console probe 192.0.2.12"), 0, "{}", all.text());
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn until_a_set_is_taken_nothing_goes_to_a_destination_with_a_stored_route() {
    let env = support::test_env(537);
    let console = console(&env);
    console
        .write(
            "notification_route",
            2,
            json!({"spec": {"name": "soc-hook", "channel": "webhook", "min_severity": "low"}}),
        )
        .await;
    unreadable_rule(&console).await;
    console.feed.refresh().await.expect("read");
    console.feed.start_reporting();
    let (hook, all) = (sp::Receiver::start().await, sp::Receiver::start().await);
    let state = MemoryStateBackend::new();
    let caps = json!({"rate_caps": {"window_secs": 3600, "per_rule": 1}});
    let mut h = routed_on(&env, &console, &hook, &all, &state, caps).await;
    let sid = support::session_id(&env);
    for n in 1..=2 {
        let decoy = support::decoy_id(&env);
        let touch = sa::internal(sa::event(
            Dataset::Http,
            &sid,
            "192.0.2.10",
            &decoy,
            n as i64,
            n,
        ));
        h.send_event(&touch, FARM).await.expect("sent");
    }
    h.settle().await.expect("settled");
    // The file's alerts and cap notices go where no route is stored, and nowhere else.
    until(&h, &env, || {
        about(&all, "Internal decoy") > 0 && all.text().contains("rate cap")
    })
    .await;
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 10
    })
    .await;
    assert!(hook.items().is_empty(), "{}", hook.text());

    // The set is taken: the route is applied.
    console.remove("alert_rule", 3).await;
    console.feed.refresh().await.expect("read");
    let decoy = support::decoy_id(&env);
    let touch = sa::internal(sa::event(
        Dataset::Honeytoken,
        &sid,
        "192.0.2.11",
        &decoy,
        3,
        3,
    ));
    h.send_event(&touch, FARM).await.expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || !hook.items().is_empty()).await;
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_route_decides_what_its_destination_gets() {
    let env = support::test_env(523);
    let console = console(&env);
    console
        .write(
            "notification_route",
            1,
            json!({"spec": {"name": "soc-hook", "channel": "webhook", "min_severity": "low",
                            "notify_on": ["opened", "renotified", "updated"],
                            "rules": [INTERNAL]}}),
        )
        .await;
    console.feed.start_reporting();
    let (hook, all) = (sp::Receiver::start().await, sp::Receiver::start().await);
    let mut h = routed(&env, &console, &hook, &all).await;
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    let touch = |secs: i64, n: u64| {
        sa::internal(sa::event(
            Dataset::Http,
            &sid,
            "192.0.2.10",
            &decoy,
            secs,
            n,
        ))
    };
    // Opened; a token used in production (not the route's rule); one more firing; and one
    // after the re-notification interval.
    h.send_event(&touch(1, 1), FARM).await.expect("sent");
    let (sid2, decoy2) = (support::session_id(&env), support::decoy_id(&env));
    let token = sa::event(Dataset::Honeytoken, &sid2, "192.0.2.11", &decoy2, 2, 2);
    h.send_event(&token, FARM).await.expect("sent");
    for (secs, n) in [(3, 3), (1000, 4)] {
        h.settle().await.expect("settled");
        h.send_event(&touch(secs, n), FARM).await.expect("sent");
    }
    h.settle().await.expect("settled");
    until(&h, &env, || hook.ids().len() >= 3 && all.ids().len() >= 2).await;
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 10
    })
    .await;
    assert_eq!(
        (
            about(&hook, INTERNAL),
            about(&hook, TOKEN),
            hook.ids().len()
        ),
        (3, 0, 3),
        "{:#?}",
        decisions(&h)
    );
    assert_eq!(
        (about(&all, INTERNAL), about(&all, TOKEN), all.ids().len()),
        (1, 1, 2),
        "{:#?}",
        decisions(&h)
    );
    assert!(
        decisions(&h).iter().any(|(_, r)| r == "not_routed"),
        "{:?}",
        decisions(&h)
    );
    // The engine says where alerts can be delivered (the report is written behind the lane).
    let both = std::collections::BTreeMap::from([
        ("all".to_owned(), "webhook".to_owned()),
        ("soc-hook".to_owned(), "webhook".to_owned()),
    ]);
    let deadline = Instant::now() + Duration::from_secs(10);
    while report(&console).await.is_none_or(|r| r.channels != both) {
        assert!(Instant::now() < deadline, "the destinations are not said");
        env.advance(Duration::from_secs(6));
        h.tick().await.expect("tick");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_route_digest_reaches_its_destination_alone() {
    let env = support::test_env(524);
    let console = console(&env);
    console
        .write(
            "notification_route",
            1,
            json!({"spec": {"name": "soc-hook", "channel": "webhook", "min_severity": "low",
                            "digest": {"every": "1m"}}}),
        )
        .await;
    let (hook, all) = (sp::Receiver::start().await, sp::Receiver::start().await);
    let mut h = routed(&env, &console, &hook, &all).await;
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    let other = support::session_id(&env);
    let first = sa::internal(sa::event(Dataset::Http, &sid, "192.0.2.10", &decoy, 1, 1));
    h.send_event(&first, FARM).await.expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || !all.ids().is_empty()).await;
    assert!(hook.ids().is_empty(), "held for the digest");
    // Event time passes the digest's period.
    let later = sa::internal(sa::event(
        Dataset::Http,
        &other,
        "192.0.2.12",
        &decoy,
        200,
        2,
    ));
    h.send_event(&later, FARM).await.expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || !hook.ids().is_empty()).await;
    assert!(about(&hook, "Digest for soc-hook") >= 1, "{}", hook.text());
    assert_eq!(about(&all, "Digest for soc-hook"), 0, "{}", all.text());
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_digest_held_for_a_route_that_is_disabled_is_not_delivered_to_it() {
    let env = support::test_env(538);
    let console = console(&env);
    let route = |enabled: bool| {
        json!({"spec": {"name": "soc-hook", "channel": "webhook", "min_severity": "low",
                        "digest": {"every": "1m"}, "enabled": enabled}})
    };
    console.write("notification_route", 1, route(true)).await;
    let (hook, all) = (sp::Receiver::start().await, sp::Receiver::start().await);
    let mut h = routed(&env, &console, &hook, &all).await;
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    let touch = |ip: &str, secs: i64, n: u64| {
        sa::internal(sa::event(Dataset::Http, &sid, ip, &decoy, secs, n))
    };
    h.send_event(&touch("192.0.2.10", 1, 1), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || !all.ids().is_empty()).await;
    assert!(hook.ids().is_empty(), "held for the digest");

    console.remove("notification_route", 1).await;
    console.write("notification_route", 1, route(false)).await;
    console.feed.refresh().await.expect("reload");
    // Event time passes the digest's period.
    h.send_event(&touch("192.0.2.12", 200, 2), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || about(&all, "192.0.2.12") > 0).await;
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 30
    })
    .await;
    assert!(hook.items().is_empty(), "{}", hook.text());
    assert_eq!(about(&all, "Digest for soc-hook"), 0, "{}", all.text());
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_digest_stays_its_routes_own_while_the_console_cannot_be_read() {
    let env = support::test_env(539);
    let console = console(&env);
    console
        .write(
            "notification_route",
            1,
            json!({"spec": {"name": "soc-hook", "channel": "webhook", "min_severity": "low",
                            "digest": {"every": "1m"}}}),
        )
        .await;
    console.feed.refresh().await.expect("read");
    let (hook, all) = (sp::Receiver::start().await, sp::Receiver::start().await);
    let state = MemoryStateBackend::new();
    let mut h = routed_on(&env, &console, &hook, &all, &state, json!({})).await;
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    let touch = |ip: &str, secs: i64, n: u64| {
        sa::internal(sa::event(Dataset::Http, &sid, ip, &decoy, secs, n))
    };
    h.send_event(&touch("192.0.2.10", 1, 1), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || !all.ids().is_empty()).await;
    assert!(hook.ids().is_empty(), "held for the digest");
    h.finish().await.expect("stopped");

    // The next run has not read the console when the digest falls due.
    let unread = console_on(&env, console.state.clone(), console.docs.clone());
    let mut h = routed_on(&env, &unread, &hook, &all, &state, json!({})).await;
    h.send_event(&touch("192.0.2.12", 200, 2), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || about(&hook, "Digest for soc-hook") > 0).await;
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 10
    })
    .await;
    assert_eq!(about(&all, "Digest for soc-hook"), 0, "{}", all.text());
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disabled_route_gets_no_rate_cap_notice() {
    let env = support::test_env(531);
    let console = console(&env);
    console
        .write(
            "notification_route",
            1,
            json!({"spec": {"name": "soc-hook", "channel": "webhook", "min_severity": "low",
                            "enabled": false}}),
        )
        .await;
    let (hook, all) = (sp::Receiver::start().await, sp::Receiver::start().await);
    let caps = json!({"rate_caps": {"window_secs": 3600, "per_rule": 1}});
    let mut h = routed_with(&env, &console, &hook, &all, caps).await;
    let sid = support::session_id(&env);
    for n in 1..=2 {
        let decoy = support::decoy_id(&env);
        let touch = sa::internal(sa::event(
            Dataset::Http,
            &sid,
            "192.0.2.10",
            &decoy,
            n as i64,
            n,
        ));
        h.send_event(&touch, FARM).await.expect("sent");
    }
    h.settle().await.expect("settled");
    until(&h, &env, || all.text().contains("rate cap")).await;
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 10
    })
    .await;
    assert!(hook.items().is_empty(), "{}", hook.text());
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_digest_of_a_deleted_route_goes_to_its_destination_alone() {
    let env = support::test_env(532);
    let console = console(&env);
    console
        .write(
            "notification_route",
            1,
            json!({"spec": {"name": "soc-hook", "channel": "webhook", "min_severity": "low",
                            "digest": {"every": "1h"}}}),
        )
        .await;
    let (hook, all) = (sp::Receiver::start().await, sp::Receiver::start().await);
    let mut h = routed(&env, &console, &hook, &all).await;
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    let touch = |ip: &str, secs: i64, n: u64| {
        sa::internal(sa::event(Dataset::Http, &sid, ip, &decoy, secs, n))
    };
    h.send_event(&touch("192.0.2.10", 1, 1), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || !all.ids().is_empty()).await;
    assert!(hook.ids().is_empty(), "held for the digest");
    console.remove("notification_route", 1).await;
    console.feed.refresh().await.expect("reload");
    h.send_event(&touch("192.0.2.12", 2, 2), FARM)
        .await
        .expect("sent");
    h.settle().await.expect("settled");
    until(&h, &env, || about(&hook, "Digest for soc-hook") > 0).await;
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 10
    })
    .await;
    assert_eq!(about(&all, "Digest for soc-hook"), 0, "{}", all.text());
    h.finish().await.expect("stopped");
}

/// A console that takes `max_records` records of each collection.
fn small_console(env: &Arc<TestEnv>, settings: ConsoleSettings) -> Console {
    let clock: Arc<dyn Env> = env.clone();
    let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(clock.clone()));
    let docs: Arc<dyn CasActorStateStore> = Arc::new(MemoryCasActorStateStore::new(clock.clone()));
    let feed = ConsoleFeed::new(state.clone(), docs.clone(), clock, settings);
    Console { state, docs, feed }
}

/// What the alert lane last reported as refused.
async fn refused_report(console: &Console) -> Option<String> {
    report(console).await?.refused
}

/// Ticks until the report says `what` (`None`: that nothing is refused).
async fn until_reported(h: &Harness, env: &TestEnv, console: &Console, what: Option<&str>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        env.advance(Duration::from_secs(6));
        h.tick().await.expect("tick");
        tokio::time::sleep(Duration::from_millis(15)).await;
        let refused = refused_report(console).await;
        let there = match what {
            Some(what) => refused.as_deref().is_some_and(|r| r.contains(what)),
            None => refused.is_none(),
        };
        if there {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{what:?} not reported: {refused:?}"
        );
    }
}

/// A pipeline publishing the scripted indicators, the addresses `198.18.<n>.1` for each event
/// number `n` of `events`.
async fn feeding(
    env: &Arc<TestEnv>,
    console: &Console,
    rx: &sp::Receiver,
    events: std::ops::RangeInclusive<u64>,
) -> (Harness, String, String) {
    let script = sp::script();
    let (sid, decoy) = (support::session_id(env), support::decoy_id(env));
    for n in events {
        script.lock().insert(
            sp::event_id(n),
            vec![sp::indicator(
                "ipv4",
                &format!("198.18.{n}.1"),
                0.9,
                &[&sid],
            )],
        );
    }
    console.feed.start_reporting();
    let dest = sp::webhook("feed", &rx.url(), &["indicators"], "green");
    let state = MemoryStateBackend::new();
    let h = publishing(env, console, &script, &state, dest, 50).await;
    (h, sid, decoy)
}

async fn propose(h: &mut Harness, sid: &str, decoy: &str, n: u64) {
    h.send_event(
        &http(sid, &format!("198.18.{n}.1"), decoy, n as i64, n),
        FARM,
    )
    .await
    .expect("sent");
    h.settle().await.expect("settled");
}

fn refused_unloaded(h: &Harness) -> bool {
    decisions(h)
        .iter()
        .any(|(_, r)| r == "console_lists_unavailable")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_allow_list_keeps_working_while_the_alert_set_is_refused() {
    let env = support::test_env(533);
    let console = small_console(
        &env,
        ConsoleSettings {
            max_records: 1,
            ..ConsoleSettings::default()
        },
    );
    console.feed.refresh().await.expect("read");
    let rx = sp::Receiver::start().await;
    let (mut h, sid, decoy) = feeding(&env, &console, &rx, 31..=32).await;

    // More windows than the instance takes, and an allow entry written after them.
    for n in 1..=2 {
        console
            .write("maintenance_window", n, json!({"spec": {"id": n}}))
            .await;
    }
    console.allow(1, "198.18.31.0/24").await;
    console.feed.refresh().await.expect("read again");
    until_reported(
        &h,
        &env,
        &console,
        Some("maintenance_window: more than 1 records"),
    )
    .await;
    propose(&mut h, &sid, &decoy, 31).await;
    propose(&mut h, &sid, &decoy, 32).await;
    until(&h, &env, || !published(&rx).is_empty()).await;
    assert_eq!(published(&rx), ["198.18.32.1"]);

    console.remove("maintenance_window", 1).await;
    console.remove("maintenance_window", 2).await;
    console.feed.refresh().await.expect("read");
    until_reported(&h, &env, &console, None).await;
    h.finish().await.expect("stopped");
}

/// Records written before the API refused them, or by something else: each holds back what it
/// might allow, and only one that says nothing about that holds back everything.
/// [`propose`], the session's client also showing `ja3`.
async fn propose_fingerprint(h: &mut Harness, sid: &str, decoy: &str, n: u64, ja3: &str) {
    let mut ev = http(sid, &format!("198.18.{n}.1"), decoy, n as i64, n);
    let tls = ev.tls.get_or_insert_with(Default::default);
    tls.client.get_or_insert_with(Default::default).ja3 = Some(ja3.to_owned());
    h.send_event(&ev, FARM).await.expect("sent");
    h.settle().await.expect("settled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_record_holds_only_what_it_might_allow() {
    let env = support::test_env(535);
    let console = console(&env);
    // A name no publisher reads, a network with a space, and one that reads two ways.
    console
        .write(
            "allow_entry",
            1,
            json!({"category": "partner", "kind": "domain",
                   "value": "xn--a.partner-site.com"}),
        )
        .await;
    console
        .write(
            "known_scanner",
            2,
            json!({"spec": {"name": "survey", "networks":
                            ["::ffff:198.18.51.0/24", "198.18.52.0/24 "]}}),
        )
        .await;
    console.feed.refresh().await.expect("read");
    console.feed.start_reporting();
    let rx = sp::Receiver::start().await;
    let script = sp::script();
    let decoy = support::decoy_id(&env);
    // One session an event: a session has one source.
    let sids: std::collections::BTreeMap<u64, String> =
        (51..=58).map(|n| (n, support::session_id(&env))).collect();
    let sid = |n: u64| sids[&n].as_str();
    // 54, 55, 57 and 58 are client fingerprints: nothing about an allowed address or name
    // concerns them.
    let ja3 = |n: u64| format!("{n:032x}");
    for n in [51, 52, 53, 56] {
        script.lock().insert(
            sp::event_id(n),
            vec![sp::indicator(
                "ipv4",
                &format!("198.18.{n}.1"),
                0.9,
                &[sid(n)],
            )],
        );
    }
    for n in [54, 55, 57, 58] {
        script.lock().insert(
            sp::event_id(n),
            vec![sp::indicator("ja3", &ja3(n), 0.9, &[sid(n)])],
        );
    }
    let dest = sp::webhook("feed", &rx.url(), &["indicators"], "green");
    let state = MemoryStateBackend::new();
    let mut h = publishing(&env, &console, &script, &state, dest, 50).await;
    let has = |value: &str| published(&rx).iter().any(|v| v == value);

    for n in 51..=53 {
        propose(&mut h, sid(n), &decoy, n).await;
    }
    propose_fingerprint(&mut h, sid(54), &decoy, 54, &ja3(54)).await;
    propose_fingerprint(&mut h, sid(55), &decoy, 55, &ja3(55)).await;
    until(&h, &env, || {
        has("198.18.53.1") && has(&ja3(54)) && has(&ja3(55))
    })
    .await;
    let mut sent = published(&rx);
    sent.sort();
    assert_eq!(sent, [ja3(54), ja3(55), "198.18.53.1".to_owned()]);
    until_reported(
        &h,
        &env,
        &console,
        Some("names related to xn--a.partner-site.com"),
    )
    .await;
    let why = refused_report(&console).await.expect("said");
    assert!(why.contains("known_scanner r2"), "{why}");
    assert!(why.contains("read as 198.18.51.0/24 and ::/24"), "{why}");

    // A network that cannot be read at all: every address waits, the rest goes on.
    console.allow(3, "nope").await;
    console.feed.refresh().await.expect("read");
    until_reported(&h, &env, &console, Some("addresses and networks")).await;
    propose(&mut h, sid(56), &decoy, 56).await;
    propose_fingerprint(&mut h, sid(57), &decoy, 57, &ja3(57)).await;
    until(&h, &env, || has(&ja3(57))).await;
    assert!(!has("198.18.56.1"), "{:?}", published(&rx));
    assert!(refused_unloaded(&h), "{:?}", decisions(&h));

    // A record that does not say what it is about: everything waits.
    console
        .write(
            "allow_entry",
            4,
            json!({"category": "partner", "kind": "planet", "value": "x"}),
        )
        .await;
    console.feed.refresh().await.expect("read");
    until_reported(&h, &env, &console, Some("nothing is published to feeds")).await;
    propose_fingerprint(&mut h, sid(58), &decoy, 58, &ja3(58)).await;
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 10
    })
    .await;
    assert!(!has(&ja3(58)), "{:?}", published(&rx));
    h.finish().await.expect("stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publishing_stops_while_the_allow_list_cannot_be_loaded() {
    let env = support::test_env(534);
    let console = small_console(
        &env,
        ConsoleSettings {
            list_bound: 1,
            ..ConsoleSettings::default()
        },
    );
    console.allow(1, "198.18.41.0/24").await;
    console.feed.refresh().await.expect("read");
    let rx = sp::Receiver::start().await;
    let (mut h, sid, decoy) = feeding(&env, &console, &rx, 42..=45).await;

    // One entry too many: which addresses are allowed is no longer known.
    console.allow(2, "198.18.42.0/24").await;
    console.feed.refresh().await.expect("read again");
    until_reported(&h, &env, &console, Some("allow_entry: more than 1 records")).await;
    propose(&mut h, &sid, &decoy, 42).await;
    propose(&mut h, &sid, &decoy, 43).await;
    assert!(refused_unloaded(&h), "{:?}", decisions(&h));
    assert!(published(&rx).is_empty(), "{:?}", published(&rx));
    assert!(
        refused_report(&console)
            .await
            .is_some_and(|r| r.contains("nothing is published"))
    );

    // Back under the bound: publishing resumes.
    console.remove("allow_entry", 1).await;
    console.feed.refresh().await.expect("read");
    until_reported(&h, &env, &console, None).await;
    propose(&mut h, &sid, &decoy, 44).await;
    until(&h, &env, || !published(&rx).is_empty()).await;
    assert_eq!(published(&rx), ["198.18.44.1"]);

    // A network that cannot be read holds every address, and is named.
    console.remove("allow_entry", 2).await;
    console
        .write(
            "allow_entry",
            9,
            json!({"category": "partner", "kind": "network", "value": "nope"}),
        )
        .await;
    console.feed.refresh().await.expect("read");
    until_reported(&h, &env, &console, Some("allow_entry r9")).await;
    propose(&mut h, &sid, &decoy, 45).await;
    let mut rounds = 0;
    until(&h, &env, || {
        rounds += 1;
        rounds > 10
    })
    .await;
    assert_eq!(published(&rx), ["198.18.44.1"]);
    h.finish().await.expect("stopped");
}
