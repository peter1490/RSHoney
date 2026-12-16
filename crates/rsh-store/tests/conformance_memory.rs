//! The conformance suites against the in-memory doubles (no external service needed).

use std::sync::Arc;

use rsh_base::{Env, TestEnv};
use rsh_store::conformance;
use rsh_store::state::MemoryStateStore;

#[tokio::test]
async fn state_double_conforms() {
    let env = Arc::new(TestEnv::default());
    let store = MemoryStateStore::new(env.clone() as Arc<dyn Env>);
    let clock_env = env.clone();
    let clock = move |d| clock_env.advance(d);
    conformance::state::run(&store, env.as_ref(), &clock)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
}

#[tokio::test]
async fn sorted_query_double_conforms() {
    let env = Arc::new(TestEnv::default());
    let store = MemoryStateStore::new(env.clone() as Arc<dyn Env>);
    conformance::query::run(&store, env.as_ref())
        .await
        .unwrap_or_else(|e| panic!("{e}"));
}

#[tokio::test]
async fn object_double_conforms() {
    use bytes::Bytes;
    use rsh_core::Sha256Digest;
    use rsh_core::ports::ObjectStore;
    use rsh_store::StoreError;
    use rsh_store::objects::{MemoryObjects, ObjectStoreExt};

    let env = Arc::new(TestEnv::default());
    let store = MemoryObjects::new(env.clone() as Arc<dyn Env>);
    conformance::objects::run(&store, env.as_ref(), Default::default())
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    // Corruption at rest is detected on read, by `get` and by `get_stream`.
    let stored = store.put(Bytes::from_static(b"evidence")).await.unwrap();
    assert!(store.corrupt(&stored.sha256, Bytes::from_static(b"tampered")));
    assert!(matches!(
        store.get(&stored.sha256).await,
        Err(rsh_core::ports::PortError::Integrity(_))
    ));
    let mut s = store.get_stream(&stored.sha256).await.unwrap().unwrap();
    let mut last = None;
    while let Some(item) = futures::StreamExt::next(&mut s).await {
        last = Some(item);
    }
    assert!(matches!(last, Some(Err(StoreError::Integrity(_)))));
    assert_eq!(Sha256Digest::of(b"evidence"), stored.sha256);
}

#[tokio::test]
async fn actor_state_double_conforms() {
    use rsh_store::actor_state::{ActorStateLimits, MemoryCasActorStateStore};

    let env = Arc::new(TestEnv::default());
    let store = MemoryCasActorStateStore::with_limits(
        env.clone() as Arc<dyn Env>,
        ActorStateLimits {
            max_entries: 16,
            ..ActorStateLimits::default()
        },
    );
    let clock_env = env.clone();
    let clock = move |d| clock_env.advance(d);
    conformance::actor_state::run(&store, env.as_ref(), &clock)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
}

#[tokio::test]
async fn event_double_conforms() {
    use rsh_store::config::QueryLimits;
    use rsh_store::events::MemoryEventStore;

    let env = Arc::new(TestEnv::default());
    let store = MemoryEventStore::new(env.clone() as Arc<dyn Env>, QueryLimits::default(), 100_000);
    let now = rsh_core::Timestamp::now(env.as_ref());
    conformance::events::run(&store, env.as_ref(), now)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
}
