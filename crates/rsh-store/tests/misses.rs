//! The miss records on the in-memory store (PostgreSQL: the `miss_records` step of
//! `tests/postgres.rs`).

#[path = "common/misses.rs"]
mod miss_suite;

use std::sync::Arc;

use rsh_core::{Sha256Digest, Timestamp};
use rsh_store::state::misses::{MissBasis, MissLimits, MissRequest, MissSighting, record_misses};
use rsh_store::state::{MemoryStateStore, StateLimits};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn miss_records_on_the_memory_store() {
    let env = miss_suite::env();
    let state = Arc::new(MemoryStateStore::new(miss_suite::dynamic(&env)));
    miss_suite::suite(state, &env).await.expect("suite");
}

#[tokio::test]
async fn a_store_that_takes_few_operations_gets_small_transactions() {
    let env = miss_suite::env();
    let few = StateLimits {
        max_ops: 12,
        ..StateLimits::default()
    };
    let state = MemoryStateStore::with_limits(miss_suite::dynamic(&env), few);
    let at = Timestamp::now(env.as_ref());
    let sightings: Vec<MissSighting> = (0_u64..40)
        .map(|n| MissSighting {
            event: Sha256Digest::of(&n.to_be_bytes()).0,
            at,
            profile: "illustrative-portal@1.0.0".parse().expect("profile"),
            shape: Sha256Digest::of(&(n + 1_000).to_be_bytes()).0,
            reason: "no_route".into(),
            near_route: None,
            basis: MissBasis::None,
            request: MissRequest {
                protocol: "http".into(),
                ..MissRequest::default()
            },
            decoy: None,
            session: None,
            source: None,
        })
        .collect();
    let limits = MissLimits {
        max_new_per_source_per_hour: 100,
        ..MissLimits::default()
    };
    let report = record_misses(&state, &sightings, &limits)
        .await
        .expect("recorded");
    assert_eq!((report.counted, report.created), (40, 40), "{report:?}");
}
