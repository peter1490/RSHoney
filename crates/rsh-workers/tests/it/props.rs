//! Property tests: order per key under parallel lanes; arbitrary bytes from the bus.

use crate::support;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use proptest::prelude::*;
use rsh_core::Dataset;
use rsh_workers::harness::Harness;
use rsh_workers::item::WorkItem;
use rsh_workers::partition::Partition;
use rsh_workers::source::Settlement;
use rsh_workers::stage::{
    FailurePolicy, LaneInfo, Stage, StageContext, StageError, StageRegistration, StageSpec,
};
use rsh_workers::{Registry, WorkerError};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .build()
        .unwrap()
}

// ------------------------------------------------------------------------------------------
// Order per key
// ------------------------------------------------------------------------------------------

const PROBE: StageSpec = StageSpec {
    name: "order-probe",
    description: "records the order it sees, per session, with random delays",
    needs: &[],
    produces: &[],
    after: &["sessionise"],
    before: &[],
    partition: Partition::Session,
    budget: Duration::from_secs(2),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: false,
    placeholder: false,
};

type Seen = Arc<Mutex<Vec<(String, u64)>>>;

struct Probe {
    seen: Seen,
}

#[async_trait]
impl Stage for Probe {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        _cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        let Some(ev) = item.event.as_ref() else {
            return Ok(());
        };
        let sid = ev
            .rshoney
            .session
            .as_ref()
            .and_then(|s| s.id.clone())
            .unwrap_or_default();
        let n = ev
            .event
            .id
            .as_deref()
            .and_then(|i| u64::from_str_radix(i, 16).ok())
            .unwrap_or(u64::MAX);
        // Uneven per-item work so lanes race each other.
        let d = item.raw.sha256().first().copied().unwrap_or(0) % 4;
        tokio::time::sleep(Duration::from_micros(u64::from(d) * 150)).await;
        self.seen.lock().push((sid, n));
        Ok(())
    }
}

fn probe_registration(seen: Seen) -> StageRegistration {
    StageRegistration::new(PROBE, move |_setup| {
        let seen = seen.clone();
        let f = move |_lane: LaneInfo| -> Result<Box<dyn Stage>, WorkerError> {
            Ok(Box::new(Probe { seen: seen.clone() }))
        };
        Ok(Arc::new(f) as Arc<dyn rsh_workers::stage::LaneFactory>)
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 8, ..ProptestConfig::default() })]

    #[test]
    fn order_is_kept_per_session(
        picks in prop::collection::vec(0usize..12, 40..160),
        lanes in 1usize..6,
        batch in 1usize..40,
    ) {
        let rt = runtime();
        rt.block_on(async move {
            let env = support::test_env(51);
            let sessions: Vec<String> = (0..12).map(|_| support::session_id(&env)).collect();
            let decoy = support::decoy_id(&env);
            let seen: Seen = Arc::new(Mutex::new(Vec::new()));
            let registry = Registry::builtin().with(probe_registration(seen.clone()));
            let mut h = Harness::builder()
                .env(env.clone())
                .registry(registry)
                .configure(|c| {
                    c.lanes = lanes;
                    c.fetch_batch = batch;
                })
                .start()
                .await
                .unwrap();
            let mut sent: BTreeMap<String, Vec<u64>> = BTreeMap::new();
            for (n, &s) in picks.iter().enumerate() {
                let n = n as u64;
                let sid = &sessions[s];
                let ip = format!("192.0.2.{}", s);
                let ev = support::readdress(support::sample(Dataset::Http), sid, &ip, &decoy, n as i64, n);
                // A session always comes from one farm node.
                h.send_event(&ev, &format!("farm-{}", s % 3)).await.unwrap();
                sent.entry(sid.clone()).or_default().push(n);
            }
            h.settle().await.unwrap();
            let stored = h.stored_events();
            h.finish().await.unwrap();

            let mut probed: BTreeMap<String, Vec<u64>> = BTreeMap::new();
            for (sid, n) in seen.lock().iter() {
                probed.entry(sid.clone()).or_default().push(*n);
            }
            assert_eq!(probed, sent, "stage order per session");
            let mut written: BTreeMap<String, Vec<u64>> = BTreeMap::new();
            for (_, e) in &stored {
                let sid = e.rshoney.session.as_ref().and_then(|s| s.id.clone()).unwrap();
                let n = u64::from_str_radix(e.event.id.as_deref().unwrap(), 16).unwrap();
                written.entry(sid).or_default().push(n);
            }
            assert_eq!(written, sent, "write order per session");
        });
    }
}

// ------------------------------------------------------------------------------------------
// Arbitrary bytes
// ------------------------------------------------------------------------------------------

fn payload() -> impl Strategy<Value = Vec<u8>> {
    let valid = serde_json::to_vec(&support::sample(Dataset::Http)).unwrap();
    let flip = {
        let valid = valid.clone();
        prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8).prop_map(
            move |edits| {
                let mut v = valid.clone();
                for (i, b) in edits {
                    let at = i.index(v.len());
                    v[at] = b;
                }
                v
            },
        )
    };
    let cut = {
        let valid = valid.clone();
        any::<prop::sample::Index>().prop_map(move |i| valid[..i.index(valid.len())].to_vec())
    };
    prop_oneof![
        3 => prop::collection::vec(any::<u8>(), 0..512),
        3 => flip,
        2 => cut,
        1 => Just(valid),
        1 => prop::collection::vec(any::<u8>(), 3000..9000),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bus_messages_are_processed_or_quarantined(
        msgs in prop::collection::vec(payload(), 1..40),
    ) {
        let rt = runtime();
        rt.block_on(async move {
            let in_flight_bytes_max = 256 * 1024;
            let mut h = Harness::builder()
                .stage_config("ingest", serde_json::json!({ "max_event_bytes": 8192 }))
                .configure(|c| {
                    c.in_flight_bytes_max = in_flight_bytes_max;
                    c.lanes = 3;
                })
                .start()
                .await
                .unwrap();
            for m in &msgs {
                h.send_raw(m.clone(), "farm-x").await.unwrap();
            }
            h.settle().await.unwrap();
            let m = h.metrics().unwrap();
            let st = m.status();
            assert!(st.in_flight_bytes <= in_flight_bytes_max as i64);
            assert_eq!(st.in_flight, 0);
            let stored = h.stored_events().len() as u64;
            let log = h.finish().await.unwrap();
            let all = log.all();
            let mut by_msg: HashMap<u64, Settlement> = HashMap::new();
            for (n, s) in all {
                by_msg.insert(n, s);
            }
            assert_eq!(by_msg.len(), msgs.len(), "every message settled once");
            let mut dead = 0u64;
            for s in by_msg.values() {
                match s {
                    Settlement::Ack => {}
                    Settlement::DeadLetter(d) => {
                        dead += 1;
                        assert!(d.contains("reason="), "{d}");
                    }
                    Settlement::Nak(_) => panic!("nak at the end of a run"),
                }
            }
            let duplicates = m.duplicates.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(stored + dead + duplicates, msgs.len() as u64);
        });
    }
}
