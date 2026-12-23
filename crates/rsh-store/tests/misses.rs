//! The miss records on the in-memory store (PostgreSQL: the `miss_records` step of
//! `tests/postgres.rs`).

#[path = "common/misses.rs"]
mod miss_suite;

use std::sync::Arc;

use rsh_store::state::MemoryStateStore;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn miss_records_on_the_memory_store() {
    let env = miss_suite::env();
    let state = Arc::new(MemoryStateStore::new(miss_suite::dynamic(&env)));
    miss_suite::suite(state, &env).await.expect("suite");
}
