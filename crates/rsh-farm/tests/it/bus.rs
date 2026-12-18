//! Bus outage and recovery: events are spooled while the bus is down and all of them are
//! delivered, once, when it comes back; sessions never wait for the bus.

use crate::common;

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::*;
use rsh_bus::spool::SpoolingConfig;
use rsh_farm::config::NodeConfig;

fn event_ids(v: &[serde_json::Value]) -> Vec<String> {
    v.iter()
        .filter_map(|e| e.pointer("/event/id").and_then(|i| i.as_str()))
        .map(str::to_owned)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bus_outage_loses_nothing_and_never_blocks_sessions() {
    let mut farm = Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, dir| {
            let mut s = SpoolingConfig::new(
                c.node.name.clone(),
                rsh_bus::spool::SpoolConfig::new(dir.join("spool")),
            );
            s.retry_initial_ms = 20;
            s.retry_max_ms = 100;
            c.bus.spooling = Some(s);
        })),
        ..FarmOpts::default()
    })
    .await;
    let addr = farm.http_addr();

    // Before the outage.
    assert_eq!(
        http_once(addr, &get_request("/favicon.ico")).await,
        golden("favicon.http")
    );
    let before = farm.wait_summaries(1).await;
    let before_ids = event_ids(&before);

    // Outage: sessions are served at full speed and nothing reaches the bus.
    farm.publisher.set_down(true);
    let t0 = Instant::now();
    for _ in 0..5 {
        assert_eq!(
            http_once(addr, &get_request("/favicon.ico")).await,
            golden("favicon.http")
        );
    }
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "sessions waited for the bus"
    );
    let attempts = farm.publisher.attempts.load(Ordering::SeqCst);
    eventually("publishing is retried", || {
        farm.publisher.attempts.load(Ordering::SeqCst) > attempts
    })
    .await;
    eventually("events are spooled", || {
        let h = farm.node().publisher().health();
        h.queue_depth + h.spool_records > 0
    })
    .await;
    assert_eq!(
        farm.publisher.messages().len(),
        before.len(),
        "published while down"
    );

    // Recovery: everything arrives, once.
    farm.publisher.set_down(false);
    let after = farm.wait_summaries(6).await;
    eventually("the spool drains", || {
        let h = farm.node().publisher().health();
        h.queue_depth == 0 && h.spool_records == 0
    })
    .await;
    let after = {
        // Late events of the last sessions.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let v = farm.event_values();
        assert!(v.len() >= after.len());
        v
    };
    assert_events_valid(&after);
    let ids = event_ids(&after);
    let unique: BTreeSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len(), "duplicates delivered");
    for id in &before_ids {
        assert!(unique.contains(id), "event {id} lost");
    }
    // Six sessions, each with an HTTP event and a summary.
    assert_eq!(summaries(&after).len(), 6);
    assert_eq!(of_dataset(&after, "rshoney.http").len(), 6);
    let sessions: BTreeSet<_> = summaries(&after).iter().map(|e| session_of(e)).collect();
    for e in of_dataset(&after, "rshoney.http") {
        assert!(sessions.contains(session_of(e)));
    }
    let report = farm.stop().await;
    assert!(report.drained);
}
