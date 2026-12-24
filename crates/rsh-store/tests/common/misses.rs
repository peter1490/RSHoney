//! The miss records (`rsh_store::state::misses`), run on the in-memory store and on
//! PostgreSQL.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsh_base::{BoxFuture, Env, TestEnv};
use rsh_core::{DecoyId, ProfileRef, SessionId, Sha256Digest, Timestamp};
use rsh_store::StoreResult;
use rsh_store::health::{HealthReport, SchemaVersion};
use rsh_store::state::misses::{
    MISS_COLLECTION, MISS_TALLY_COLLECTION, MissBasis, MissLimits, MissRequest, MissSighting,
    MissTally, miss_key, purge_miss_marks, record_misses,
};
use rsh_store::state::model::Setting;
use rsh_store::state::{
    Applied, AuditRecord, ChangeSet, Cond, Entity, HistoryEntry, ListQuery, Op, OutboxMessage,
    OutboxRewrite, RowPage, SqlValue, StateLimits, StateStore, StoredRow, TableSpec,
    api_collection_range, api_record_id, api_record_row, api_records,
};
use serde_json::{Value, json};
use uuid::Uuid;

type R = Result<(), String>;

fn check(ok: bool, what: impl FnOnce() -> String) -> R {
    if ok { Ok(()) } else { Err(what()) }
}

/// A sighting of shape `shape` in event `event`, under `profile`.
fn sighting(env: &TestEnv, profile: &str, shape: u64, event: u64) -> MissSighting {
    let tag = format!("{profile}/{event}");
    MissSighting {
        event: Sha256Digest::of(tag.as_bytes()).0,
        at: Timestamp::now(env),
        profile: profile.parse::<ProfileRef>().expect("profile"),
        shape: Sha256Digest::of(&shape.to_be_bytes()).0,
        reason: "no_route".into(),
        near_route: Some("login".into()),
        basis: MissBasis::Degraded,
        request: MissRequest {
            protocol: "http".into(),
            method: Some("GET".into()),
            target: Some(format!("/x/{shape}")),
            excerpt: format!("GET /x/{shape} HTTP/1.1"),
            request_sha256: Some(Sha256Digest::of(tag.as_bytes())),
            access: None,
        },
        decoy: Some(DecoyId::generate(env)),
        session: Some(SessionId::generate(env)),
        source: Some("198.51.100.7".parse().expect("ip")),
    }
}

async fn row(state: &dyn StateStore, collection: &str, key: &str) -> Option<StoredRow> {
    state
        .get_row(Setting::TABLE, api_record_id(collection, key))
        .await
        .expect("read")
}

fn value(row: &StoredRow) -> Value {
    match &row.values[1] {
        rsh_store::state::SqlValue::Json(v) => v.clone(),
        other => panic!("{other:?}"),
    }
}

async fn tally(state: &dyn StateStore, key: &str) -> MissTally {
    let r = row(state, MISS_TALLY_COLLECTION, key).await.expect("tally");
    serde_json::from_value(value(&r)).expect("tally")
}

/// The records of `profile`.
async fn records(state: &dyn StateStore, profile: &str) -> Vec<(String, Value)> {
    api_records(state, MISS_COLLECTION, 50_000)
        .await
        .expect("listed")
        .into_iter()
        .filter(|r| r.value["profile"] == profile)
        .map(|r| (r.key, r.value))
        .collect()
}

/// What an analyst writes on a record (rsh-api writes the whole record at its revision).
async fn edit(state: &dyn StateStore, key: &str, change: impl FnOnce(&mut Value)) {
    let r = row(state, MISS_COLLECTION, key).await.expect("record");
    let mut v = value(&r);
    change(&mut v);
    let values = api_record_row(MISS_COLLECTION, key, v).expect("row");
    let cs = ChangeSet::new("user:dee").op(Op::Update {
        table: Setting::TABLE,
        id: r.id,
        expected_revision: r.meta.revision,
        values,
    });
    state.apply(&cs).await.expect("edited");
}

fn limits() -> MissLimits {
    MissLimits {
        max_open_per_profile: 3,
        max_new_per_source_per_hour: 100,
        max_records: 1_000,
        seen_retention_days: 8,
        example_retention_days: 30,
    }
}

async fn counting(state: &dyn StateStore, env: &TestEnv) -> R {
    let p = "acme-counting@1.0";
    let l = limits();
    let first = sighting(env, p, 1, 1);
    let key = miss_key(&first.profile, &first.shape);
    let r = record_misses(state, std::slice::from_ref(&first), &l)
        .await
        .map_err(|e| e.to_string())?;
    check(r.created == 1 && r.counted == 1, || format!("first: {r:?}"))?;
    let record = row(state, MISS_COLLECTION, &key).await.expect("record");
    let v = value(&record);
    check(
        v["id"] == key
            && key.starts_with("mis_")
            && v["status"] == "open"
            && v["basis"] == "degraded"
            && v["count"] == 1
            && v["near_route"] == "login"
            && v["replays"] == json!([])
            && v["request"]["request_sha256"] == json!(first.request.request_sha256),
        || format!("record: {v}"),
    )?;

    // Delivered again, alone and among new ones: counted once.
    let more: Vec<MissSighting> = (2..=40).map(|e| sighting(env, p, 1, e)).collect();
    let mut batch = vec![first.clone(), first.clone()];
    batch.extend(more.clone());
    let r = record_misses(state, &batch, &l)
        .await
        .map_err(|e| e.to_string())?;
    check(
        r.counted == 39 && r.duplicates == 2 && r.created == 0,
        || format!("batch: {r:?}"),
    )?;
    let r = record_misses(state, &batch, &l)
        .await
        .map_err(|e| e.to_string())?;
    check(r.counted == 0 && r.duplicates == 41, || {
        format!("again: {r:?}")
    })?;
    let t = tally(state, &key).await;
    check(t.count == 40, || format!("count {}", t.count))?;
    check(t.decoys.len() == 32 && t.sessions.len() == 32, || {
        format!("{} decoys, {} sessions", t.decoys.len(), t.sessions.len())
    })?;
    check(
        t.sessions.last() == more.last().and_then(|s| s.session.as_ref()),
        || "the latest sessions are kept".into(),
    )?;
    // Counting does not move the record: an analyst's If-Match holds.
    let after = row(state, MISS_COLLECTION, &key).await.expect("record");
    check(after.meta.revision == record.meta.revision, || {
        "counting changed the record".into()
    })?;

    // Closed, it is still counted and stays closed, with what the analyst wrote.
    edit(state, &key, |v| {
        v["status"] = "closed".into();
        v["closure"] = json!({"resolution": "accepted", "closed_by": "user:dee",
            "closed_at": "2026-01-01T00:00:00Z"});
    })
    .await;
    record_misses(state, &[sighting(env, p, 1, 41)], &l)
        .await
        .map_err(|e| e.to_string())?;
    let v = value(&row(state, MISS_COLLECTION, &key).await.expect("record"));
    check(
        v["status"] == "closed" && v["closure"]["resolution"] == "accepted",
        || format!("closed: {v}"),
    )?;
    check(tally(state, &key).await.count == 41, || {
        "a closed miss is counted".into()
    })
}

async fn examples(state: &dyn StateStore, env: &TestEnv) -> R {
    let p = "acme-examples@1.0";
    let l = limits();
    let mut none = sighting(env, p, 1, 1);
    none.request.request_sha256 = None;
    none.basis = MissBasis::Twin;
    let key = miss_key(&none.profile, &none.shape);
    let go = async |s: MissSighting| {
        record_misses(state, &[s], &l)
            .await
            .map_err(|e| e.to_string())
    };
    go(none).await?;
    edit(state, &key, |v| v["note_of_the_lab"] = "kept".into()).await;

    let mut marked = sighting(env, p, 1, 2);
    marked.request.access = Some("credential".into());
    marked.basis = MissBasis::Twin;
    go(marked.clone()).await?;
    let v = value(&row(state, MISS_COLLECTION, &key).await.expect("record"));
    check(
        v["request"]["access"] == "credential" && v["basis"] == "twin",
        || format!("marked: {v}"),
    )?;

    let plain = sighting(env, p, 1, 3);
    go(plain.clone()).await?;
    // A later marked one does not replace the plain one.
    let mut again = sighting(env, p, 1, 4);
    again.request.access = Some("credential".into());
    again.basis = MissBasis::None;
    go(again).await?;
    let v = value(&row(state, MISS_COLLECTION, &key).await.expect("record"));
    check(
        v["request"]["request_sha256"] == json!(plain.request.request_sha256)
            && v["request"]["access"].is_null()
            && v["basis"] == "none"
            && v["note_of_the_lab"] == "kept",
        || format!("plain: {v}"),
    )
}

async fn bounds(state: &dyn StateStore, env: &TestEnv) -> R {
    let p = "acme-bounds@1.0";
    let l = limits();
    // Three shapes are recorded, the rest counted on the overflow record.
    let batch: Vec<MissSighting> = (1..=10).map(|n| sighting(env, p, n, n)).collect();
    let r = record_misses(state, &batch, &l)
        .await
        .map_err(|e| e.to_string())?;
    check(
        r.created == 3 && r.left_out_profile == 7 && r.counted == 10,
        || format!("profile limit: {r:?}"),
    )?;
    let all = records(state, p).await;
    check(all.len() == 4, || format!("{} records", all.len()))?;
    let (overflow, v) = all
        .iter()
        .find(|(_, v)| v["reason"] == "left_out_profile_limit")
        .ok_or("no overflow record")?;
    check(
        v["request"]["request_sha256"].is_null() && v["request"]["target"].is_null(),
        || format!("overflow: {v}"),
    )?;
    check(tally(state, overflow).await.count == 7, || {
        "7 left out".into()
    })?;
    // A recorded shape is counted without limit; the overflow keeps counting.
    let r = record_misses(
        state,
        &[sighting(env, p, 1, 100), sighting(env, p, 50, 101)],
        &l,
    )
    .await
    .map_err(|e| e.to_string())?;
    check(r.counted == 2 && r.left_out_profile == 1, || {
        format!("{r:?}")
    })?;
    check(tally(state, overflow).await.count == 8, || {
        "8 left out".into()
    })?;

    // Closing the overflow record does not hide what it goes on counting.
    edit(state, overflow, |v| {
        v["status"] = "closed".into();
        v["closure"] = json!({"resolution": "accepted"});
    })
    .await;
    record_misses(state, &[sighting(env, p, 51, 150)], &l)
        .await
        .map_err(|e| e.to_string())?;
    let v = value(
        &row(state, MISS_COLLECTION, overflow)
            .await
            .expect("overflow"),
    );
    check(v["status"] == "open" && v.get("closure").is_none(), || {
        format!("reopened: {v}")
    })?;
    check(tally(state, overflow).await.count == 9, || {
        "9 left out".into()
    })?;

    // One closed: room for one more, seen when the open ones are counted again.
    let closed = miss_key(&batch[0].profile, &batch[0].shape);
    edit(state, &closed, |v| v["status"] = "closed".into()).await;
    env.advance(Duration::from_secs(60));
    let r = record_misses(
        state,
        &[sighting(env, p, 60, 102), sighting(env, p, 61, 103)],
        &l,
    )
    .await
    .map_err(|e| e.to_string())?;
    check(r.created == 1 && r.left_out_profile == 1, || {
        format!("after closing: {r:?}")
    })?;

    // One source: two new shapes an hour. Another source and the next hour have room.
    let p = "acme-sources@1.0";
    let l = MissLimits {
        max_open_per_profile: 100,
        max_new_per_source_per_hour: 2,
        ..l
    };
    env.advance(Duration::from_secs(3_600));
    let batch: Vec<MissSighting> = (1..=5).map(|n| sighting(env, p, n, n)).collect();
    let r = record_misses(state, &batch, &l)
        .await
        .map_err(|e| e.to_string())?;
    check(r.created == 2 && r.left_out_source == 3, || {
        format!("source limit: {r:?}")
    })?;
    let mut other = sighting(env, p, 3, 30);
    other.source = Some("203.0.113.9".parse().expect("ip"));
    let r = record_misses(state, &[other], &l)
        .await
        .map_err(|e| e.to_string())?;
    check(r.created == 1, || format!("another source: {r:?}"))?;
    env.advance(Duration::from_secs(3_600));
    let r = record_misses(state, &[sighting(env, p, 4, 40)], &l)
        .await
        .map_err(|e| e.to_string())?;
    check(r.created == 1, || format!("next hour: {r:?}"))?;

    // The collection is bounded as a whole.
    let p = "acme-full@1.0";
    let l = MissLimits {
        max_records: 1,
        ..l
    };
    let r = record_misses(state, &[sighting(env, p, 1, 1)], &l)
        .await
        .map_err(|e| e.to_string())?;
    check(r.created == 0 && r.left_out_records == 1, || {
        format!("record limit: {r:?}")
    })
}

async fn writers_and_purge(state: Arc<dyn StateStore>, env: &TestEnv) -> R {
    let p = "acme-race@1.0";
    let l = MissLimits {
        max_open_per_profile: 100,
        ..limits()
    };
    // Four writers, the same 60 events of 3 shapes, at once.
    let batch: Vec<MissSighting> = (0..60).map(|n| sighting(env, p, n % 3, n)).collect();
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (state, batch) = (state.clone(), batch.clone());
        tasks.push(tokio::spawn(async move {
            record_misses(state.as_ref(), &batch, &l).await
        }));
    }
    let (mut counted, mut duplicates, mut created) = (0, 0, 0);
    for t in tasks {
        let r = t
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        counted += r.counted;
        duplicates += r.duplicates;
        created += r.created;
    }
    check(counted == 60 && duplicates == 180 && created == 3, || {
        format!("writers: {counted} counted, {duplicates} duplicates, {created} created")
    })?;
    for (key, _) in records(state.as_ref(), p).await {
        let n = tally(state.as_ref(), &key).await.count;
        check(n == 20, || format!("{key}: {n}"))?;
    }

    // Marks stay for the retention, then go.
    let state = state.as_ref();
    let purge = async || {
        purge_miss_marks(state, &l, 10_000)
            .await
            .map_err(|e| e.to_string())
    };
    env.advance(Duration::from_secs(7 * 86_400));
    let early = purge().await?;
    let r = record_misses(state, &batch, &l)
        .await
        .map_err(|e| e.to_string())?;
    check(r.duplicates == 60, || {
        format!("within the retention ({early} removed): {r:?}")
    })?;
    env.advance(Duration::from_secs(3 * 86_400));
    let late = purge().await?;
    check(late >= 60, || format!("{late} removed"))?;
    check(purge().await? == 0, || "nothing left".into())?;

    // The hour counters go first: one row removed leaves every old mark.
    let mut old = sighting(env, "acme-order@1.0", 1, 1);
    old.at = Timestamp::from_unix_seconds(old.at.unix_millis() / 1_000 - 12 * 86_400)
        .ok_or("an old time")?;
    let mut recent = sighting(env, "acme-order@1.0", 2, 2);
    recent.at = Timestamp::from_unix_seconds(recent.at.unix_millis() / 1_000 - 3 * 3_600)
        .ok_or("a recent time")?;
    let both = [old.clone(), recent];
    record_misses(state, &both, &l)
        .await
        .map_err(|e| e.to_string())?;
    let one = purge_miss_marks(state, &l, 1)
        .await
        .map_err(|e| e.to_string())?;
    let r = record_misses(state, std::slice::from_ref(&old), &l)
        .await
        .map_err(|e| e.to_string())?;
    check(one == 1 && r.duplicates == 1, || {
        format!("{one} removed, then {r:?}")
    })?;
    let rest = purge().await?;
    check(rest == 1, || format!("the old mark: {rest}"))
}

/// An example whose bytes are no longer kept gives way to a newer one.
async fn expiry(state: &dyn StateStore, env: &TestEnv) -> R {
    let p = "acme-expiry@1.0";
    let l = limits();
    let first = sighting(env, p, 1, 1);
    let key = miss_key(&first.profile, &first.shape);
    let see = async |s: MissSighting| -> Result<Value, String> {
        record_misses(state, &[s], &l)
            .await
            .map_err(|e| e.to_string())?;
        let v = value(&row(state, MISS_COLLECTION, &key).await.expect("record"));
        Ok(v["request"]["request_sha256"].clone())
    };
    let day = |n: u64| env.advance(Duration::from_secs(n * 86_400));
    see(first.clone()).await?;
    // Within the retention the example stays.
    day(29);
    let kept = see(sighting(env, p, 1, 2)).await?;
    check(kept == json!(first.request.request_sha256), || {
        format!("day 29: {kept}")
    })?;
    // Past it, the newer one takes its place.
    day(2);
    let third = sighting(env, p, 1, 3);
    let replaced = see(third.clone()).await?;
    check(replaced == json!(third.request.request_sha256), || {
        format!("day 31: {replaced}")
    })?;
    // Past it again, a request that cannot be replayed: no replay of bytes that are gone.
    day(31);
    let mut fourth = sighting(env, p, 1, 4);
    fourth.request.request_sha256 = None;
    let gone = see(fourth).await?;
    check(gone.is_null(), || format!("day 62: {gone}"))
}

/// Everything, on an empty store whose clock is `env`.
pub async fn suite(state: Arc<dyn StateStore>, env: &TestEnv) -> R {
    counting(state.as_ref(), env).await?;
    examples(state.as_ref(), env).await?;
    writers_and_purge(state.clone(), env).await?;
    opposite_orders(state.clone(), env).await?;
    clients(state.as_ref(), env).await?;
    bounds(state.as_ref(), env).await?;
    reads(state.clone(), env).await?;
    expiry(state.as_ref(), env).await
}

/// What a transaction reads: the records once, whatever the number of profile versions, and
/// nothing about a source once the profile is full.
async fn reads(state: Arc<dyn StateStore>, env: &TestEnv) -> R {
    let seen = Recording::new(state);
    let l = MissLimits {
        max_open_per_profile: 1,
        ..limits()
    };
    let counter = |s: &MissSighting| {
        let hour = s.at.unix_millis().div_euclid(3_600_000);
        let source = s.source.expect("source").to_string();
        api_record_id(
            &format!("miss_source.h{hour}"),
            &Sha256Digest::of(source.as_bytes()).to_hex(),
        )
    };
    // Three versions not met before, in one transaction.
    let batch: Vec<MissSighting> = ["reads-a@1.0", "reads-b@1.0", "reads-c@1.0"]
        .iter()
        .zip(0..)
        .map(|(p, n)| sighting(env, p, 1, n))
        .collect();
    let r = record_misses(&seen, &batch, &l)
        .await
        .map_err(|e| e.to_string())?;
    check(r.created == 3 && seen.scans() == 1, || {
        format!("{} scans, {r:?}", seen.scans())
    })?;
    check(seen.read(counter(&batch[0])), || {
        "the source counter was not read".into()
    })?;
    // Full now: a new shape in a new hour reads no source counter.
    env.advance(Duration::from_secs(3_600));
    let more = sighting(env, "reads-a@1.0", 2, 10);
    let r = record_misses(&seen, std::slice::from_ref(&more), &l)
        .await
        .map_err(|e| e.to_string())?;
    check(
        r.left_out_profile == 1 && !seen.read(counter(&more)),
        || format!("full: {r:?}"),
    )
}

/// A state store that notes the rows read by identifier and the scans of the miss records.
struct Recording {
    inner: Arc<dyn StateStore>,
    rows: Mutex<Vec<Uuid>>,
    scans: AtomicUsize,
}

impl Recording {
    fn new(inner: Arc<dyn StateStore>) -> Self {
        Self {
            inner,
            rows: Mutex::default(),
            scans: AtomicUsize::new(0),
        }
    }

    fn scans(&self) -> usize {
        self.scans.load(Ordering::Relaxed)
    }

    fn read(&self, id: Uuid) -> bool {
        self.rows.lock().expect("rows").contains(&id)
    }
}

impl StateStore for Recording {
    fn now(&self) -> Timestamp {
        self.inner.now()
    }

    fn limits(&self) -> StateLimits {
        self.inner.limits()
    }

    fn apply<'a>(&'a self, changes: &'a ChangeSet) -> BoxFuture<'a, StoreResult<Applied>> {
        self.inner.apply(changes)
    }

    fn get_row<'a>(
        &'a self,
        table: &'static TableSpec,
        id: Uuid,
    ) -> BoxFuture<'a, StoreResult<Option<StoredRow>>> {
        self.rows.lock().expect("rows").push(id);
        self.inner.get_row(table, id)
    }

    fn list_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, StoreResult<RowPage>> {
        let (low, _) = api_collection_range(MISS_COLLECTION);
        let scan = Cond::Ge("id".into(), SqlValue::Uuid(low));
        if query.after.is_none() && query.conditions.contains(&scan) {
            self.scans.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.list_rows(table, query)
    }

    fn count_rows<'a>(
        &'a self,
        table: &'static TableSpec,
        conditions: &'a [Cond],
        include_deleted: bool,
    ) -> BoxFuture<'a, StoreResult<u64>> {
        self.inner.count_rows(table, conditions, include_deleted)
    }

    fn history<'a>(
        &'a self,
        table: &'static TableSpec,
        id: Uuid,
    ) -> BoxFuture<'a, StoreResult<Vec<HistoryEntry>>> {
        self.inner.history(table, id)
    }

    fn audit_records(
        &self,
        after: i64,
        limit: u32,
    ) -> BoxFuture<'_, StoreResult<Vec<AuditRecord>>> {
        self.inner.audit_records(after, limit)
    }

    fn claim_outbox<'a>(
        &'a self,
        consumer: &'a str,
        limit: u32,
        lease: Duration,
    ) -> BoxFuture<'a, StoreResult<Vec<OutboxMessage>>> {
        self.inner.claim_outbox(consumer, limit, lease)
    }

    fn ack_outbox<'a>(
        &'a self,
        consumer: &'a str,
        seqs: &'a [i64],
    ) -> BoxFuture<'a, StoreResult<u64>> {
        self.inner.ack_outbox(consumer, seqs)
    }

    fn rewrite_outbox<'a>(
        &'a self,
        after: i64,
        limit: u32,
        rewrite: &'a (dyn Fn(&mut OutboxMessage) -> bool + Send + Sync),
    ) -> BoxFuture<'a, StoreResult<OutboxRewrite>> {
        self.inner.rewrite_outbox(after, limit, rewrite)
    }

    fn schema_version(&self) -> BoxFuture<'_, StoreResult<Option<SchemaVersion>>> {
        self.inner.schema_version()
    }

    fn health(&self) -> BoxFuture<'_, HealthReport> {
        self.inner.health()
    }
}

/// The source limit holds for a client, not an address: a whole IPv6 /64 is one, and an
/// IPv4-mapped address is its IPv4 address.
async fn clients(state: &dyn StateStore, env: &TestEnv) -> R {
    let limits = MissLimits {
        max_open_per_profile: 1_000,
        max_new_per_source_per_hour: 3,
        max_records: 10_000,
        ..MissLimits::default()
    };
    let profile = "clients@1.0.0";
    let from = |n: u64, ip: &str| MissSighting {
        source: Some(ip.parse().expect("ip")),
        ..sighting(env, profile, n, n)
    };
    // Ten addresses of one /64, one new shape each.
    let one_prefix: Vec<MissSighting> = (0..10)
        .map(|n| from(n, &format!("2001:db8:1:2:{n:x}:{n:x}:0:{n:x}")))
        .collect();
    let r = record_misses(state, &one_prefix, &limits)
        .await
        .map_err(|e| e.to_string())?;
    check((r.created, r.left_out_source) == (3, 7), || {
        format!("{r:?}")
    })?;
    // The next /64 is another client.
    let r = record_misses(state, &[from(20, "2001:db8:1:3::1")], &limits)
        .await
        .map_err(|e| e.to_string())?;
    check(r.created == 1, || format!("{r:?}"))?;
    // One IPv4 address, written both ways: one client. Its neighbour is another.
    let both: Vec<MissSighting> = (30..34)
        .map(|n| {
            from(
                n,
                if n % 2 == 0 {
                    "198.51.100.200"
                } else {
                    "::ffff:198.51.100.200"
                },
            )
        })
        .chain([from(40, "::ffff:198.51.100.201")])
        .collect();
    let r = record_misses(state, &both, &limits)
        .await
        .map_err(|e| e.to_string())?;
    check((r.created, r.left_out_source) == (4, 1), || {
        format!("{r:?}")
    })
}

/// Two writers that meet the same shapes in opposite orders, round after round: every write
/// goes through (a database deadlock would be an error here) and every event counts once.
async fn opposite_orders(state: Arc<dyn StateStore>, env: &TestEnv) -> R {
    const ROUNDS: u64 = 8;
    const SHAPES: u64 = 40;
    let limits = MissLimits {
        max_open_per_profile: 1_000,
        max_new_per_source_per_hour: 1_000,
        max_records: 10_000,
        ..MissLimits::default()
    };
    let profile = "opposite-orders@1.0.0";
    for round in 0..ROUNDS {
        let batch = |writer: u64| {
            let mut all: Vec<MissSighting> = (0..SHAPES)
                .map(|n| sighting(env, profile, n, round * 1_000 + writer * 100 + n))
                .collect();
            if writer == 1 {
                all.reverse();
            }
            all
        };
        let writers = [0, 1].map(|w| {
            let (state, all) = (state.clone(), batch(w));
            tokio::spawn(async move { record_misses(state.as_ref(), &all, &limits).await })
        });
        for w in writers {
            let report = w
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("round {round}: {e}"))?;
            check(report.counted == SHAPES, || format!("{report:?}"))?;
        }
    }
    let made = records(state.as_ref(), profile).await;
    check(made.len() == 40, || format!("{} records", made.len()))?;
    for (key, _) in made {
        let count = tally(state.as_ref(), &key).await.count;
        check(count == ROUNDS * 2, || format!("{key}: {count}"))?;
    }
    Ok(())
}

/// The environment the suite runs on.
pub fn env() -> Arc<TestEnv> {
    Arc::new(TestEnv::new(1_800_000_000, 11))
}

/// As the store takes it.
pub fn dynamic(env: &Arc<TestEnv>) -> Arc<dyn Env> {
    env.clone()
}
