//! The console's lists in the stages: an allow-listed address never reaches a blocking feed,
//! whenever the entry was written; a known scanner is labelled. The records are written here as
//! rsh-api writes them (rsh-api's own suite checks that what it writes is what is read).

use std::sync::Arc;
use std::time::{Duration, Instant};

use rsh_base::{Env, TestEnv};
use rsh_core::{Dataset, Event};
use rsh_store::actor_state::MemoryCasActorStateStore;
use rsh_store::state::model::{Setting, kind};
use rsh_store::state::{MemoryStateStore, StateStore, StateStoreExt, api_collection_range};
use rsh_workers::console::{ConsoleFeed, ConsoleSettings};
use rsh_workers::harness::Harness;
use rsh_workers::records::DerivedRecord;
use rsh_workers::stage::Services;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::stage_publish_support as sp;
use crate::support;

const FARM: &str = "farm-1";

struct Console {
    state: Arc<MemoryStateStore>,
    feed: ConsoleFeed,
}

fn console(env: &Arc<TestEnv>) -> Console {
    let clock: Arc<dyn Env> = env.clone();
    let state = Arc::new(MemoryStateStore::new(clock.clone()));
    let docs = Arc::new(MemoryCasActorStateStore::new(clock.clone()));
    let feed = ConsoleFeed::new(state.clone(), docs, clock, ConsoleSettings::default());
    Console { state, feed }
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
        let state: &dyn StateStore = self.state.as_ref();
        state.create("system:test", &row).await.expect("written");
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
