//! A twin that stops being whole (a sandbox process that dies) is destroyed when the driver
//! says so, not at the next health check.

mod common;

use std::sync::Arc;

use common::*;
use rsh_twin::events::HealthSubject;
use rsh_twin::{DestroyReason, TwinEvent};

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !ready() {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting until {what}"));
}

fn destroyed(h: &Harness) -> Vec<DestroyReason> {
    h.obs
        .events()
        .into_iter()
        .filter_map(|r| match r.event {
            TwinEvent::TwinDestroyed { reason, .. } => Some(reason),
            _ => None,
        })
        .collect()
}

fn failures(h: &Harness) -> Vec<String> {
    h.obs
        .events()
        .into_iter()
        .filter_map(|r| match r.event {
            TwinEvent::HealthFailure {
                subject: HealthSubject::Twin { .. },
                detail,
            } => Some(detail),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_warm_twin_that_ends_is_destroyed_without_a_health_check() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 2));
    h.pool.maintain().await;
    let twin = h.driver.live_twins().pop().expect("warm twin");
    // No maintain() from here on: nothing but the watch can find out.
    h.driver.end_twin(&twin, "the egress agent ended");
    until("the dead twin is destroyed", || {
        h.driver.live_twins().is_empty()
    })
    .await;
    until("and reported", || destroyed(&h).len() == 1).await;
    assert_eq!(destroyed(&h), vec![DestroyReason::Unhealthy]);
    assert_eq!(failures(&h), vec!["the egress agent ended".to_owned()]);
    // The pool makes another one, which is not taken for the dead one.
    assert_eq!(h.pool.maintain().await.created, 1);
    assert_eq!(h.driver.live_twins().len(), 1);
}

#[tokio::test]
async fn the_lease_of_an_assigned_twin_that_ends_is_revoked_at_once() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 2));
    h.pool.maintain().await;
    let lease = h.pool.acquire(&kind("web"), "s1").await.expect("lease");
    let revoked = lease.revoked();
    h.driver.end_twin(lease.twin_id(), "the twin ended");
    tokio::time::timeout(std::time::Duration::from_secs(5), revoked.cancelled())
        .await
        .expect("revoked");
    until("destroyed", || {
        !h.driver.live_twins().contains(lease.twin_id())
    })
    .await;
}

#[tokio::test]
async fn a_twin_that_ends_while_it_is_made_fails_without_waiting_for_the_ready_deadline() {
    let mut config = pool_config(vec![kind_config("web", 1, 1)], 1);
    // Far longer than the test waits: only the end of the twin can finish the creation.
    config.timeouts.ready_ms = 3_600_000;
    let h = harness(config);
    h.driver.set_all_unhealthy(true);
    let pool = h.pool.clone();
    let making = tokio::spawn(async move { pool.maintain().await });
    until("the twin exists", || !h.driver.live_twins().is_empty()).await;
    let twin = h.driver.live_twins().pop().expect("twin");
    h.driver.end_twin(&twin, "the twin ended");
    let report = tokio::time::timeout(std::time::Duration::from_secs(5), making)
        .await
        .expect("the creation ends with the twin")
        .expect("maintain");
    assert_eq!(report.created, 0);
    let detail = h.obs.events().into_iter().find_map(|r| match r.event {
        TwinEvent::TwinCreateFailed { detail, .. } => Some(detail),
        _ => None,
    });
    let detail = detail.expect("a failed creation");
    assert!(
        detail.starts_with("the twin ended before it was ready"),
        "{detail}"
    );
    assert!(h.driver.live_twins().is_empty(), "the remains are removed");
    assert_eq!(destroyed(&h), vec![DestroyReason::PrepareFailed]);
}

#[tokio::test]
async fn a_frozen_twin_stays_paused_when_it_ends() {
    let h = harness(pool_config(vec![kind_config("web", 1, 2)], 2));
    h.pool.maintain().await;
    let twin = h.driver.live_twins().pop().expect("warm twin");
    h.pool.freeze("test").await;
    h.driver.end_twin(&twin, "ended while frozen");
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(h.driver.is_paused(&twin), "a frozen twin is kept");
    assert!(failures(&h).is_empty());
}

#[tokio::test]
async fn a_dropped_pool_lets_go_of_its_driver() {
    let h = harness(pool_config(vec![kind_config("web", 2, 2)], 2));
    h.pool.maintain().await;
    assert_eq!(h.driver.live_twins().len(), 2);
    let driver = h.driver.clone();
    drop(h);
    until("the watches of the twins end", || {
        Arc::strong_count(&driver) == 1
    })
    .await;
}
