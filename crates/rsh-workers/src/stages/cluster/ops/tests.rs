//! The analyst operation queue against the keyed-document double: at most once across
//! crashes, documents changed under it, store failures and namespaces longer than one poll.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env, TestEnv};
use rsh_cluster::{
    ActorId, AnalystAction, ClusterConfig, Clusterer, Observation, OpId, SourceId, Timestamp,
};
use rsh_core::ports::{ActorStateStore, PortError, Revisioned, SwapOutcome};
use rsh_store::StoreResult;
use rsh_store::actor_state::{
    ActorStateLimits, CasActorStateStore, CasOutcome, MemoryCasActorStateStore, StateEntry,
};
use serde_json::{Value, json};

use super::{OPS_NAMESPACE, OpsQueue, OpsQueueConfig, OpsTally};
use crate::stage::LaneInfo;

const NS: &str = OPS_NAMESPACE;

/// What the double is told to refuse.
#[derive(Default)]
struct Faults {
    /// `get` of these keys fails.
    get: BTreeSet<String>,
    /// Writes of these keys fail as over a limit.
    swap: BTreeSet<String>,
    /// Everything fails: the store is down.
    down: bool,
}

struct Store {
    inner: MemoryCasActorStateStore,
    faults: Mutex<Faults>,
}

impl Store {
    fn check(
        &self,
        key: &str,
        set: impl Fn(&Faults) -> &BTreeSet<String>,
    ) -> Result<(), PortError> {
        let f = self.faults.lock();
        if f.down {
            return Err(PortError::Unavailable("down".into()));
        }
        if set(&f).contains(key) {
            return Err(PortError::LimitExceeded {
                what: "refused by the test",
                limit: 0,
            });
        }
        Ok(())
    }
}

impl ActorStateStore for Store {
    fn get<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            self.check(key, |f| &f.get)?;
            self.inner.get(ns, key).await
        })
    }
    fn put<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), PortError>> {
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
    fn supports_revisions(&self) -> bool {
        true
    }
    fn get_revisioned<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Revisioned>, PortError>> {
        Box::pin(async move {
            self.check(key, |f| &f.get)?;
            self.inner.get_revisioned(ns, key).await
        })
    }
    fn compare_and_swap<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
        expected: Option<u64>,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<SwapOutcome, PortError>> {
        Box::pin(async move {
            self.check(key, |f| &f.swap)?;
            self.inner
                .compare_and_swap(ns, key, expected, value, ttl)
                .await
        })
    }
    fn delete_if_revision<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
        expected: u64,
    ) -> BoxFuture<'a, Result<SwapOutcome, PortError>> {
        self.inner.delete_if_revision(ns, key, expected)
    }
}

impl CasActorStateStore for Store {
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

struct World {
    env: Arc<TestEnv>,
    store: Arc<Store>,
    engine: Clusterer,
    cfg: OpsQueueConfig,
}

fn source(n: usize) -> SourceId {
    SourceId::new(format!("session:s{n}")).unwrap()
}

impl World {
    /// An engine with `actors` unlinked sources, each its own actor, and an empty queue.
    fn new(actors: usize) -> Self {
        let env = Arc::new(TestEnv::new(1_797_218_100, 11));
        let store = Arc::new(Store {
            inner: MemoryCasActorStateStore::new(env.clone()),
            faults: Mutex::new(Faults::default()),
        });
        let mut engine =
            Clusterer::new(ClusterConfig::default(), env.clone() as Arc<dyn Env>).unwrap();
        for n in 0..actors {
            let at = Timestamp::from_system_time(env.now());
            engine.ingest(Observation::new(source(n), at)).unwrap();
        }
        engine.settle(None);
        Self {
            env,
            store,
            engine,
            cfg: OpsQueueConfig::default(),
        }
    }

    fn queue(&self) -> OpsQueue {
        let store: Arc<dyn CasActorStateStore> = self.store.clone();
        OpsQueue::new(self.cfg.clone(), store, LaneInfo { lane: 0, lanes: 1 })
    }

    fn actor(&self, n: usize) -> ActorId {
        self.engine.actor_of(&source(n)).unwrap().clone()
    }

    /// The engine as a restart from a checkpoint taken now would have it.
    fn checkpoint(&self) -> rsh_cluster::Snapshot {
        self.engine.snapshot()
    }

    fn restart(&mut self, snapshot: rsh_cluster::Snapshot) {
        self.engine = Clusterer::restore(
            ClusterConfig::default(),
            self.env.clone() as Arc<dyn Env>,
            snapshot,
        )
        .unwrap();
    }

    /// Writes a request document as rsh-api does, under its own id.
    async fn request(&self, id: &str, action: &AnalystAction, revision: Option<u64>) {
        let doc = json!({
            "id": id,
            "actor": self.actor(0).as_str(),
            "expected_revision": revision,
            "action": action,
            "requested_by": "analyst-1",
            "requested_at": "2026-12-14T03:00:00Z",
            "status": "pending",
            "detail": null,
            "new_actors": [],
            "kept": "as written",
        });
        self.put(id, &doc).await;
    }

    fn merge(&self, a: usize, b: usize) -> AnalystAction {
        AnalystAction::Merge {
            actors: vec![self.actor(a), self.actor(b)],
        }
    }

    async fn put(&self, key: &str, doc: &Value) {
        let bytes = Bytes::from(serde_json::to_vec(doc).unwrap());
        self.store.put(NS, key, bytes, None).await.unwrap();
    }

    async fn doc(&self, key: &str) -> Value {
        let b = self.store.inner.get(NS, key).await.unwrap().unwrap();
        serde_json::from_slice(&b).unwrap()
    }

    async fn revision(&self, key: &str) -> u64 {
        let r = self.store.inner.get_revisioned(NS, key).await.unwrap();
        r.unwrap().revision
    }

    async fn status(&self, key: &str) -> String {
        self.doc(key).await["status"].as_str().unwrap().to_owned()
    }

    /// One tick: poll and apply.
    async fn tick(&mut self, q: &mut OpsQueue) -> OpsTally {
        let mut t = OpsTally::default();
        let polled = q.poll(&mut t).await;
        q.apply(&mut self.engine, polled, &mut t);
        t
    }
}

/// A checkpoint of the queue is committed.
fn commit(q: &mut OpsQueue, id: u64) {
    q.before_snapshot(id);
    q.committed(id);
}

async fn write_back(q: &mut OpsQueue) -> OpsTally {
    let mut t = OpsTally::default();
    q.write_back(&mut t).await;
    t
}

#[tokio::test]
async fn an_applied_request_is_written_back_only_once_a_checkpoint_holds_it() {
    let mut w = World::new(3);
    let mut q = w.queue();
    w.request("op-1", &w.merge(0, 1), None).await;
    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.refused), (1, 0));
    assert_eq!(w.actor(0), w.actor(1));
    assert_eq!(q.backlog(), 1);

    // Not covered yet, and a checkpoint that began before the outcome does not cover it.
    assert_eq!(write_back(&mut q).await.written_back, 0);
    q.committed(6);
    assert_eq!(write_back(&mut q).await.written_back, 0);
    q.before_snapshot(7);
    assert_eq!(write_back(&mut q).await.written_back, 0);
    assert_eq!(w.status("op-1").await, "pending");

    q.committed(7);
    assert_eq!(write_back(&mut q).await.written_back, 1);
    let d = w.doc("op-1").await;
    assert_eq!(d["status"], "applied");
    let op = OpId::new(d["detail"].as_str().unwrap()).unwrap();
    assert!(w.engine.op(&op).is_some(), "{d}");
    assert_eq!(d["kept"], "as written");
    assert_eq!(d["requested_by"], "analyst-1");
    assert_eq!(q.backlog(), 0);

    // Settled documents expire.
    w.env
        .advance(Duration::from_secs(w.cfg.settled_ttl_secs + 1));
    assert!(w.store.inner.get(NS, "op-1").await.unwrap().is_none());
}

#[tokio::test]
async fn a_request_is_not_applied_twice_and_a_stale_revision_is_refused() {
    let mut w = World::new(3);
    let mut q = w.queue();
    w.request("op-1", &w.merge(0, 1), None).await;
    w.tick(&mut q).await;
    // Still pending in the store: the lane holds its outcome and leaves it alone.
    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.refused), (0, 0));
    assert_eq!(w.engine.op_log().len(), 1);

    let current = w.engine.actor(&w.actor(0)).unwrap().revision;
    w.request("op-2", &w.merge(0, 2), Some(current + 5)).await;
    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.refused), (0, 1));
    commit(&mut q, 1);
    write_back(&mut q).await;
    assert_eq!(w.status("op-1").await, "applied");
    let d = w.doc("op-2").await;
    assert_eq!(d["status"], "refused");
    assert_eq!(d["detail"], current.to_string());
    assert_ne!(w.actor(0), w.actor(2));
}

#[tokio::test]
async fn a_crash_before_the_checkpoint_applies_the_request_again_on_the_older_state() {
    let mut w = World::new(2);
    let before = w.checkpoint();
    let mut q = w.queue();
    w.request("op-1", &w.merge(0, 1), None).await;
    w.tick(&mut q).await;
    drop(q);

    // The effect is lost with the engine state; the document never left `pending`.
    w.restart(before);
    assert_ne!(w.actor(0), w.actor(1));
    let mut q = w.queue();
    let t = w.tick(&mut q).await;
    assert_eq!(t.applied, 1);
    assert_eq!(w.actor(0), w.actor(1));
    assert_eq!(w.engine.op_log().len(), 1);
}

#[tokio::test]
async fn a_crash_after_the_checkpoint_writes_the_stored_outcome_back() {
    let mut w = World::new(2);
    let mut q = w.queue();
    w.request("op-1", &w.merge(0, 1), None).await;
    w.tick(&mut q).await;
    q.before_snapshot(1);
    let (engine, outcomes) = (w.checkpoint(), q.snapshot());
    drop(q);

    w.restart(engine);
    let mut q = w.queue();
    q.restore(outcomes.clone());
    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.refused), (0, 0), "not applied a second time");
    assert_eq!(write_back(&mut q).await.written_back, 1);
    assert_eq!(w.status("op-1").await, "applied");
    let revision = w.revision("op-1").await;

    // A second crash, after the write-back but before the next checkpoint: the restored
    // outcome finds its document settled and leaves it as it is.
    let mut q = w.queue();
    q.restore(outcomes);
    let t = write_back(&mut q).await;
    assert_eq!((t.written_back, t.write_conflicts), (0, 0));
    assert_eq!(q.backlog(), 0);
    assert_eq!(w.revision("op-1").await, revision);
    assert_eq!(w.tick(&mut q).await.applied, 0);
    assert_eq!(w.engine.op_log().len(), 1);
}

#[tokio::test]
async fn a_document_changed_or_withdrawn_meanwhile_is_left_alone() {
    let mut w = World::new(4);
    let mut q = w.queue();
    w.request("op-1", &w.merge(0, 1), None).await;
    w.request("op-2", &w.merge(0, 2), None).await;
    w.request("op-3", &w.merge(0, 3), None).await;
    w.tick(&mut q).await;
    commit(&mut q, 1);

    // Withdrawn, settled by somebody else, and replaced by another request.
    w.store.delete(NS, "op-1").await.unwrap();
    let mut d = w.doc("op-2").await;
    d["status"] = "cancelled".into();
    w.put("op-2", &d).await;
    let mut d = w.doc("op-3").await;
    d["id"] = "op-3b".into();
    w.put("op-3", &d).await;
    let revisions = (w.revision("op-2").await, w.revision("op-3").await);

    let t = write_back(&mut q).await;
    assert_eq!(t.written_back, 0);
    assert_eq!(q.backlog(), 0);
    assert!(w.store.inner.get(NS, "op-1").await.unwrap().is_none());
    assert_eq!(
        (w.revision("op-2").await, w.revision("op-3").await),
        revisions
    );
}

#[tokio::test]
async fn an_oversized_request_is_refused_once() {
    let mut w = World::new(2);
    w.cfg.max_doc_bytes = 512;
    let mut q = w.queue();
    w.request("op-1", &w.merge(0, 1), None).await;
    let mut d = w.doc("op-1").await;
    d["reason"] = "x".repeat(600).into();
    w.put("op-1", &d).await;

    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.refused), (0, 1));
    commit(&mut q, 1);
    assert_eq!(write_back(&mut q).await.written_back, 1);
    assert_eq!(w.status("op-1").await, "refused");
    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.refused), (0, 0));
    assert_eq!(q.backlog(), 0);
    assert_ne!(w.actor(0), w.actor(1));
}

#[tokio::test]
async fn an_outcome_the_store_refuses_does_not_hold_up_the_others() {
    let mut w = World::new(3);
    w.cfg.max_ops_per_poll = 1;
    let mut q = w.queue();
    w.request("op-1", &w.merge(0, 1), None).await;
    w.tick(&mut q).await;
    w.request("op-2", &w.merge(0, 2), None).await;
    w.tick(&mut q).await;
    commit(&mut q, 1);
    w.store.faults.lock().swap.insert("op-1".into());

    let t = write_back(&mut q).await;
    assert_eq!((t.written_back, t.store_errors), (0, 1));
    let t = write_back(&mut q).await;
    assert_eq!(t.written_back, 1);
    assert_eq!(w.status("op-2").await, "applied");
    // The refused one stays held, so it is not applied again, and is retried.
    assert_eq!(q.backlog(), 1);
    assert_eq!(w.tick(&mut q).await.applied, 0);
    w.store.faults.lock().swap.clear();
    assert_eq!(write_back(&mut q).await.written_back, 1);
    assert_eq!(w.status("op-1").await, "applied");
}

#[tokio::test]
async fn a_store_that_is_down_loses_nothing() {
    let mut w = World::new(2);
    let mut q = w.queue();
    w.request("op-1", &w.merge(0, 1), None).await;
    w.store.faults.lock().down = true;
    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.store_errors), (0, 1));
    w.store.faults.lock().down = false;
    assert_eq!(w.tick(&mut q).await.applied, 1);
    commit(&mut q, 1);
    w.store.faults.lock().down = true;
    let t = write_back(&mut q).await;
    assert_eq!((t.written_back, t.store_errors), (0, 1));
    assert_eq!(q.backlog(), 1);
    w.store.faults.lock().down = false;
    assert_eq!(write_back(&mut q).await.written_back, 1);
}

#[tokio::test]
async fn a_request_behind_more_keys_than_one_poll_lists_is_reached() {
    let mut w = World::new(2);
    w.cfg.max_keys_per_poll = 3;
    w.cfg.max_reads_per_poll = 2;
    let mut q = w.queue();
    for n in 0..10 {
        w.put(&format!("a-{n}"), &json!({ "status": "applied" }))
            .await;
    }
    w.request("z-1", &w.merge(0, 1), None).await;

    let mut polls = 0;
    while w.tick(&mut q).await.applied == 0 {
        polls += 1;
        assert!(polls < 12, "never reached");
    }
    // Ten settled documents at two reads a poll come first.
    assert!(polls >= 5, "{polls}");
    commit(&mut q, 1);
    write_back(&mut q).await;
    assert_eq!(w.status("z-1").await, "applied");

    // The walk starts over: a request sorting before everything is found too.
    w.request("0-1", &w.merge(0, 1), None).await;
    let mut t = OpsTally::default();
    for _ in 0..12 {
        let polled = q.poll(&mut t).await;
        q.apply(&mut w.engine, polled, &mut t);
    }
    assert_eq!(t.applied + t.refused, 1);
}

#[tokio::test]
async fn a_key_that_cannot_be_read_does_not_hold_up_those_after_it() {
    let mut w = World::new(2);
    let mut q = w.queue();
    w.put("a-broken", &json!({ "status": "pending" })).await;
    w.request("z-1", &w.merge(0, 1), None).await;
    w.store.faults.lock().get.insert("a-broken".into());
    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.store_errors), (1, 1));
}

#[tokio::test]
async fn an_undo_waits_for_the_request_it_names() {
    let mut w = World::new(2);
    let mut q = w.queue();
    w.request("op-1", &w.merge(0, 1), None).await;
    let undo = AnalystAction::Undo {
        op: OpId::new("op-1").unwrap(),
    };
    w.request("op-2", &undo, None).await;
    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.refused), (1, 0));
    assert_eq!(w.actor(0), w.actor(1));
    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.refused), (1, 0), "the undo, a poll later");
    assert_ne!(w.actor(0), w.actor(1));
    commit(&mut q, 1);
    write_back(&mut q).await;
    assert_eq!(w.status("op-1").await, "applied");
    assert_eq!(w.status("op-2").await, "applied");
}

#[tokio::test]
async fn documents_that_are_not_requests_are_counted_or_refused() {
    let mut w = World::new(2);
    let mut q = w.queue();
    w.store
        .put(NS, "junk", Bytes::from_static(b"\xff\x00{"), None)
        .await
        .unwrap();
    w.put("list", &json!([1, 2])).await;
    w.put("bare", &json!({ "status": "pending" })).await;
    let t = w.tick(&mut q).await;
    assert_eq!((t.applied, t.refused, t.malformed), (0, 1, 3));
    commit(&mut q, 1);
    write_back(&mut q).await;
    assert_eq!(w.status("bare").await, "refused");
    let t = w.tick(&mut q).await;
    assert_eq!((t.refused, t.malformed), (0, 0));
}
