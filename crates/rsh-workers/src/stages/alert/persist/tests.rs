//! The alert engine's first-seen memory against the keyed-document double: order, retries,
//! writes the store refuses, and the reload.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_alert::StateWrite;
use rsh_base::{BoxFuture, TestEnv};
use rsh_core::ports::{ActorStateStore, PortError};
use rsh_store::actor_state::{ActorStateLimits, MemoryCasActorStateStore};

use super::{Persist, PersistTally, StatePersistConfig};

const NS: &str = "first_seen/high.new-tool";

fn persist(max_entries: usize) -> (Persist, Arc<MemoryCasActorStateStore>) {
    let store = Arc::new(MemoryCasActorStateStore::with_limits(
        Arc::new(TestEnv::default()),
        ActorStateLimits {
            max_entries,
            ..ActorStateLimits::default()
        },
    ));
    (
        Persist::new(StatePersistConfig::default(), store.clone()),
        store,
    )
}

fn put(key: &str) -> StateWrite {
    StateWrite::Put {
        namespace: NS.into(),
        key: key.into(),
        value: format!("seen {key}"),
    }
}

fn remove(key: &str) -> StateWrite {
    StateWrite::Remove {
        namespace: NS.into(),
        key: key.into(),
    }
}

async fn reloaded(p: &Persist) -> Vec<(String, String)> {
    let mut warm = p.load(vec![NS.to_owned()]).await;
    let (ns, entries) = warm.pop().unwrap();
    assert_eq!(ns, NS);
    entries
}

fn keys(entries: &[(String, String)]) -> Vec<&str> {
    entries.iter().map(|(k, _)| k.as_str()).collect()
}

#[tokio::test]
async fn writes_are_applied_in_order_and_read_back() {
    let (p, _) = persist(100);
    let mut t = PersistTally::default();
    let writes = vec![put("a"), put("b"), remove("a"), put("c"), remove("never")];
    assert!(p.write_all(writes, &mut t).await.is_empty());
    assert_eq!((t.written, t.failed, t.rejected), (5, 0, 0));
    let got = reloaded(&p).await;
    assert_eq!(keys(&got), ["b", "c"]);
    assert_eq!(got[0].1, "seen b");
}

#[tokio::test]
async fn a_write_the_store_refuses_holds_up_no_other() {
    let (p, _) = persist(2);
    let mut t = PersistTally::default();
    // The namespace is full at the third entry; the removal behind it makes room.
    let writes = vec![put("a"), put("b"), put("c"), remove("a"), put("d")];
    assert!(
        p.write_all(writes, &mut t).await.is_empty(),
        "nothing to retry"
    );
    assert_eq!((t.written, t.rejected, t.failed), (4, 1, 0));
    assert_eq!(keys(&reloaded(&p).await), ["b", "d"]);
}

#[tokio::test]
async fn a_cleared_namespace_loses_more_than_one_listing_holds() {
    let (p, store) = persist(100_000);
    let mut t = PersistTally::default();
    let writes: Vec<StateWrite> = (0..2500).map(|n| put(&format!("k{n}"))).collect();
    assert!(p.write_all(writes, &mut t).await.is_empty());
    assert_eq!(
        store.keys(&p.namespace(NS), 100_000).await.unwrap().len(),
        2500
    );
    let writes = vec![
        StateWrite::ClearNamespace {
            namespace: NS.into(),
        },
        put("after"),
    ];
    assert!(p.write_all(writes, &mut t).await.is_empty());
    assert_eq!(keys(&reloaded(&p).await), ["after"]);
}

#[tokio::test]
async fn the_reload_takes_only_entries_of_the_namespace_it_asked_for() {
    let (p, store) = persist(100);
    let mut t = PersistTally::default();
    assert!(p.write_all(vec![put("a")], &mut t).await.is_empty());
    let ns = p.namespace(NS);
    for (key, doc) in [
        ("junk", &b"\xff{"[..]),
        ("other", br#"{"ns":"first_seen/another","k":"x","v":"y"}"#),
    ] {
        store
            .put(&ns, key, Bytes::copy_from_slice(doc), None)
            .await
            .unwrap();
    }
    assert_eq!(keys(&reloaded(&p).await), ["a"]);
}

#[tokio::test]
async fn entries_over_the_size_limit_are_skipped_and_the_rest_written() {
    let (p, _) = persist(100);
    let mut t = PersistTally::default();
    let big = StateWrite::Put {
        namespace: NS.into(),
        key: "big".into(),
        value: "x".repeat(StatePersistConfig::default().max_value_bytes),
    };
    assert!(p.write_all(vec![big, put("a")], &mut t).await.is_empty());
    assert_eq!((t.written, t.too_large), (1, 1));
    assert_eq!(keys(&reloaded(&p).await), ["a"]);
}

/// A store whose writes fail with `fault` while it is set.
struct Faulty {
    inner: Arc<MemoryCasActorStateStore>,
    fault: Mutex<Option<PortError>>,
}

impl ActorStateStore for Faulty {
    fn get<'a>(
        &'a self,
        ns: &'a str,
        k: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        self.inner.get(ns, k)
    }

    fn put<'a>(
        &'a self,
        ns: &'a str,
        k: &'a str,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        match self.fault.lock().clone() {
            Some(e) => Box::pin(async move { Err(e) }),
            None => self.inner.put(ns, k, value, ttl),
        }
    }

    fn delete<'a>(&'a self, ns: &'a str, k: &'a str) -> BoxFuture<'a, Result<bool, PortError>> {
        self.inner.delete(ns, k)
    }

    fn keys<'a>(&'a self, ns: &'a str, n: usize) -> BoxFuture<'a, Result<Vec<String>, PortError>> {
        self.inner.keys(ns, n)
    }
}

/// Only what is wrong with the write itself is given up on: an outage, whatever it is
/// called, keeps the write for the next checkpoint.
#[tokio::test]
async fn an_outage_keeps_the_write_and_a_bad_write_is_given_up() {
    let (_, inner) = persist(100);
    let store = Arc::new(Faulty {
        inner,
        fault: Mutex::new(None),
    });
    let p = Persist::new(StatePersistConfig::default(), store.clone());
    for later in [
        PortError::Unavailable("schema: relation \"actor_state\" does not exist".into()),
        PortError::Integrity("unexpected column value".into()),
    ] {
        *store.fault.lock() = Some(later);
        let mut t = PersistTally::default();
        let rest = p.write_all(vec![put("a"), put("b")], &mut t).await;
        assert_eq!((rest.len(), t.rejected, t.failed), (2, 0, 1));
        *store.fault.lock() = None;
        assert!(p.write_all(rest, &mut t).await.is_empty());
        assert_eq!(keys(&reloaded(&p).await), ["a", "b"]);
    }
    for never in [
        PortError::Invalid("NUL in key".into()),
        PortError::LimitExceeded {
            what: "value bytes",
            limit: 1,
        },
    ] {
        *store.fault.lock() = Some(never);
        let mut t = PersistTally::default();
        assert!(p.write_all(vec![put("c")], &mut t).await.is_empty());
        assert_eq!((t.rejected, t.written), (1, 0));
    }
}
