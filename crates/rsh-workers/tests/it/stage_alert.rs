//! The `alert` stage attached to rsh-alert: rules over the pipeline's view of each item,
//! published alerts, deduplication, suppression, rate caps, state across restarts and kills,
//! hostile input, configuration errors.

use crate::support;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;

use proptest::prelude::*;
use rsh_base::{BoxFuture, Env, TestEnv};
use rsh_bus::memory::MemoryBus;
use rsh_bus::{
    ConsumerSource, ConsumerSpec, OutboundMessage, Provisioner, Publisher, StorageKind, StreamSpec,
    Telemetry, Topology,
};
use rsh_core::event::{ConnectionDetail, ConnectionPhase};
use rsh_core::ports::{ActorStateStore, PortError};
use rsh_core::{AttackStage, Dataset, Event, Severity};
use rsh_store::actor_state::MemoryCasActorStateStore;
use rsh_store::state::model::Alert;
use rsh_store::state::{AlertDetails, StateStoreExt};
use rsh_workers::WorkerError;
use rsh_workers::harness::{Harness, TEST_START_UNIX_SECS};
use rsh_workers::item::Origin;
use rsh_workers::pipeline::{Pipeline, PipelineBuilder, PipelineConfig};
use rsh_workers::records::DerivedRecord;
use rsh_workers::registry::StageSelection;
use rsh_workers::sinks::store::{StoreBackends, StoreSinkSettings, StoreSinks};
use rsh_workers::sinks::{MemoryDerivedStore, MemoryEventStore, MemoryPublisher, Sinks};
use rsh_workers::source::{BusSource, Fetched, Incoming, MessageId, MessageSource, Settle};
use rsh_workers::stage::Services;
use rsh_workers::stages::alert::{AlertStateStore, ESTATE_NAMESPACE, EstateExposureStore};
use rsh_workers::state::{MemoryStateBackend, StateBackend};
use serde_json::{Value, json};

use crate::stage_alert_support as sa;

const FARM: &str = "farm-1";

fn rules(records: &[(String, DerivedRecord)]) -> BTreeSet<String> {
    sa::alerts(records)
        .into_iter()
        .map(|(_, a)| a.rule)
        .collect()
}

fn conn(sid: &str, ip: &str, decoy: &str, secs: i64, n: u64, phase: ConnectionPhase) -> Event {
    let mut ev = sa::event(Dataset::Connection, sid, ip, decoy, secs, n);
    ev.rshoney.connection = Some(ConnectionDetail {
        phase: Some(phase),
        ..ev.rshoney.connection.clone().unwrap_or_default()
    });
    ev
}

// ---------------------------------------------------------------------------------------------
// Alerts raised and published
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alerts_are_published_with_their_severity_and_deduplicated() {
    let env = support::test_env(101);
    let mut h = sa::builder(env.clone(), sa::config(json!({})))
        .start()
        .await
        .unwrap();
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    // Three events of one source on an internal decoy: one alert.
    for i in 0..3u64 {
        let ev = sa::internal(sa::event(
            Dataset::Http,
            &sid,
            "192.0.2.10",
            &decoy,
            i as i64,
            i + 1,
        ));
        h.send_event(&ev, FARM).await.unwrap();
    }
    // A honeytoken used on a production system.
    let (sid2, decoy2) = (support::session_id(&env), support::decoy_id(&env));
    let ht = sa::event(Dataset::Honeytoken, &sid2, "192.0.2.11", &decoy2, 4, 10);
    h.send_event(&ht, FARM).await.unwrap();
    h.settle().await.unwrap();

    let published = h.published();
    let crit = sa::of_rule(&published, "crit.internal-decoy");
    assert_eq!(crit.len(), 1, "{crit:#?}");
    let (key, rec) = &crit[0];
    assert!(
        key.starts_with("alert:alr_") && key.ends_with(":opened"),
        "{key}"
    );
    assert_eq!(rec.severity, Severity::Critical);
    assert_eq!(rec.sessions, vec![sid.clone()]);
    assert!(rec.title.contains("192.0.2.10"), "{}", rec.title);
    assert!(rec.title.contains(&decoy), "{}", rec.title);
    assert!(rec.dedup_key.starts_with("crit.internal-decoy/"));
    let id = sa::alert_id(rec).unwrap();
    assert!(key.contains(id));

    let ht = sa::of_rule(&published, "crit.honeytoken-production");
    assert_eq!(ht.len(), 1);
    assert_eq!(ht[0].1.severity, Severity::Critical);
    // Nothing else: the samples are external, not novel, without a tool.
    assert_eq!(
        rules(&published),
        BTreeSet::from([
            "crit.internal-decoy".to_owned(),
            "crit.honeytoken-production".to_owned()
        ])
    );
    // Published records are also stored.
    let derived = sa::alerts(&h.derived());
    assert_eq!(derived.len(), 2);
    assert_eq!(sa::counter(&h, "alerts_opened"), 2);
    h.finish().await.unwrap();
}

/// rsh-store finds the sessions a cut alert does not list by computing the engine's grouping
/// digest from the values the alert does list: both must render it alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_store_recognises_the_grouping_the_engine_wrote() {
    let env = support::test_env(103);
    let mut h = sa::builder(env.clone(), sa::config(json!({})))
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let sources = ["192.0.2.10", "2001:db8::7"];
    for (n, ip) in (0i64..).zip(sources) {
        let sid = support::session_id(&env);
        let seq = n.unsigned_abs() + 1;
        let ev = sa::internal(sa::event(Dataset::Http, &sid, ip, &decoy, n, seq));
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.settle().await.unwrap();

    let published = h.published();
    let raised = sa::of_rule(&published, "crit.internal-decoy");
    let digests: BTreeSet<String> = raised
        .iter()
        .filter_map(|(_, a)| a.dedup_key.rsplit_once('/'))
        .map(|(_, digest)| digest.to_owned())
        .collect();
    // The pack groups this rule by decoy, then source.
    let expected: BTreeSet<String> = sources
        .iter()
        .map(|ip| rsh_store::jobs::alert_key_digest(&[&decoy, ip]))
        .collect();
    assert_eq!(digests, expected, "{raised:#?}");
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipeline_conclusions_reach_the_rules() {
    let env = support::test_env(102);
    let mut h = sa::builder(env.clone(), sa::config(json!({})))
        .start()
        .await
        .unwrap();
    let mut n = 0u64;
    let mut next = || {
        n += 1;
        n
    };
    let decoy = support::decoy_id(&env);
    // A honeytoken presented in a request (enrich's token trip).
    let ev = sa::inject(
        sa::event(
            Dataset::Http,
            &support::session_id(&env),
            "192.0.2.20",
            &decoy,
            0,
            next(),
        ),
        json!({ "trip": "tok_illustrative" }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    // A credential the credentials stage confirmed valid, with a directory match.
    let ev = sa::inject(
        sa::credential(
            "j.doe",
            "Spring2026!",
            &support::session_id(&env),
            "192.0.2.21",
            &decoy,
            1,
            next(),
        ),
        json!({ "finding": "valid_credential", "credential": { "directory_class": "employee" } }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    // A novel request.
    let mut ev = sa::event(
        Dataset::Http,
        &support::session_id(&env),
        "192.0.2.22",
        &decoy,
        2,
        next(),
    );
    ev.rshoney.novelty = Some(0.95);
    h.send_event(&ev, FARM).await.unwrap();
    // One actor: execution from one address, then interactive use from another.
    let mut a = sa::event(
        Dataset::Command,
        &support::session_id(&env),
        "192.0.2.23",
        &decoy,
        3,
        next(),
    );
    a.attribution_mut().stage = Some(Some(AttackStage::Execution));
    let actor = a.rshoney.actor.clone();
    let mut b = sa::event(
        Dataset::Command,
        &support::session_id(&env),
        "198.51.100.23",
        &decoy,
        4,
        next(),
    );
    b.attribution_mut().stage = Some(Some(AttackStage::Interactive));
    b.rshoney.actor = actor;
    h.send_event(&a, FARM).await.unwrap();
    h.send_event(&b, FARM).await.unwrap();
    // A tool seen for the first time (twice: one alert).
    for secs in [5, 6] {
        let mut ev = sa::event(
            Dataset::Http,
            &support::session_id(&env),
            "192.0.2.24",
            &decoy,
            secs,
            next(),
        );
        ev.attribution_mut().tool = Some(Some("illustrative-tool".into()));
        h.send_event(&ev, FARM).await.unwrap();
    }
    // A strong cluster link.
    let ev = sa::inject(
        sa::event(
            Dataset::Http,
            &support::session_id(&env),
            "192.0.2.25",
            &decoy,
            7,
            next(),
        ),
        json!({ "link": { "type": "shared_fingerprint", "from": "session:a", "to": "session:b", "strength": 0.9 } }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    // A source on a research-scanner list.
    let ev = sa::inject(
        sa::event(
            Dataset::Http,
            &support::session_id(&env),
            "192.0.2.26",
            &decoy,
            8,
            next(),
        ),
        json!({ "research_scanner": true }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();

    let published = h.published();
    let expect = [
        ("high.honeytoken-trip", Severity::High, 1),
        ("crit.credential-valid", Severity::Critical, 1),
        ("med.directory-match", Severity::Medium, 1),
        ("med.credential-finding", Severity::Medium, 1),
        ("med.high-novelty", Severity::Medium, 1),
        ("high.execution-then-manual", Severity::High, 1),
        ("high.new-tool", Severity::High, 1),
        ("high.cluster-link", Severity::High, 1),
        ("info.research-scanner", Severity::Informational, 1),
    ];
    for (rule, sev, count) in expect {
        let v = sa::of_rule(&published, rule);
        assert_eq!(v.len(), count, "{rule}: {:#?}", sa::alerts(&published));
        assert_eq!(v[0].1.severity, sev, "{rule}");
    }
    let seq = &sa::of_rule(&published, "high.execution-then-manual")[0].1;
    assert_eq!(seq.sessions.len(), 2, "{seq:#?}");
    assert_eq!(seq.actors.len(), 1, "{seq:#?}");
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claimed_or_supplied_conclusions_are_not_honoured() {
    let env = support::test_env(103);
    let mut h = sa::builder(env.clone(), sa::config(json!({})))
        .stage_config(
            "enrich",
            json!({ "scanner_user_agents": [{ "name": "zgrab", "contains": "zgrab" }] }),
        )
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    // Listed research scanner presenting a honeytoken: the high alert is suppressed by the
    // default known-scanners list, the informational one is raised.
    let ev = sa::inject(
        sa::event(
            Dataset::Http,
            &support::session_id(&env),
            "192.0.2.30",
            &decoy,
            0,
            1,
        ),
        json!({ "research_scanner": true, "trip": "tok_a" }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    // A scanner's user agent is a claim: nothing is suppressed.
    let mut ev = sa::inject(
        sa::event(
            Dataset::Http,
            &support::session_id(&env),
            "192.0.2.31",
            &decoy,
            1,
            2,
        ),
        json!({ "trip": "tok_b" }),
    );
    ev.user_agent.get_or_insert_with(Default::default).original =
        Some("Mozilla/5.0 zgrab/0.x".into());
    h.send_event(&ev, FARM).await.unwrap();
    // Conclusions supplied by the producer are replaced by the pipeline's.
    let ev = sa::inject(
        sa::credential(
            "zq-unlisted-7",
            "x",
            &support::session_id(&env),
            "192.0.2.32",
            &decoy,
            2,
            3,
        ),
        json!({ "trip": "tok_c" }),
    );
    let mut v = serde_json::to_value(&ev).unwrap();
    v["rshoney"]["source"] = json!({ "own_tooling": true, "known_scanner": true });
    v["rshoney"]["pipeline"] = json!({ "token_trip_count": 0 });
    v["rshoney"]["credential"]["confirmed_valid"] = json!(true);
    v["rshoney"]["credential"]["directory_match"] = json!(true);
    h.send_raw(serde_json::to_vec(&v).unwrap(), FARM)
        .await
        .unwrap();
    h.settle().await.unwrap();

    let published = h.published();
    let trips = sa::of_rule(&published, "high.honeytoken-trip");
    let titles: Vec<&str> = trips.iter().map(|(_, a)| a.title.as_str()).collect();
    assert_eq!(trips.len(), 2, "{titles:?}");
    assert!(titles.iter().any(|t| t.contains("192.0.2.31")));
    assert!(titles.iter().any(|t| t.contains("192.0.2.32")));
    let scanners = sa::of_rule(&published, "info.research-scanner");
    assert_eq!(scanners.len(), 1);
    assert!(scanners[0].1.title.contains("192.0.2.30"));
    assert!(sa::counter(&h, "firings_suppressed") >= 1);
    assert!(sa::of_rule(&published, "crit.credential-valid").is_empty());
    assert!(sa::of_rule(&published, "med.directory-match").is_empty());
    h.finish().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn windows_span_events_and_a_session_close() {
    let env = support::test_env(104);
    let mut h = sa::builder(env.clone(), sa::config(json!({})))
        .start()
        .await
        .unwrap();
    let (sid, decoy, ip) = (
        support::session_id(&env),
        support::decoy_id(&env),
        "192.0.2.40",
    );
    h.send_event(&conn(&sid, ip, &decoy, 0, 1, ConnectionPhase::Open), FARM)
        .await
        .unwrap();
    for i in 0..4u64 {
        let ev = sa::credential(
            "admin",
            &format!("guess-{i}"),
            &sid,
            ip,
            &decoy,
            1 + i as i64,
            2 + i,
        );
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.send_event(&conn(&sid, ip, &decoy, 5, 6, ConnectionPhase::Close), FARM)
        .await
        .unwrap();
    h.settle().await.unwrap();
    // Four attempts: under the threshold (five in ten minutes).
    assert!(sa::of_rule(&h.published(), "low.bruteforce").is_empty());
    assert!(sa::of_rule(&h.published(), "med.session-credentials").is_empty());

    // Past the session's grace period: a tick closes it; the closed record (four credential
    // attempts) reaches the alert stage on a carrier.
    env.advance(Duration::from_secs(130));
    h.tick().await.unwrap();
    h.checkpoint().await.unwrap();
    assert!(
        sa::wait_until(|| !sa::of_rule(&h.published(), "med.session-credentials").is_empty()).await,
        "{:#?}",
        sa::alerts(&h.published())
    );
    let closed = sa::of_rule(&h.published(), "med.session-credentials");
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].1.sessions, vec![sid.clone()]);
    assert!(closed[0].1.title.contains("4 credential attempts"));

    // A fifth attempt in a new session of the same source, within the window: the threshold
    // carries across the session close.
    let sid2 = support::session_id(&env);
    let ev = sa::credential("admin", "guess-4", &sid2, ip, &decoy, 80, 7);
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    let bf = sa::of_rule(&h.published(), "low.bruteforce");
    assert_eq!(bf.len(), 1, "{:#?}", sa::alerts(&h.published()));
    assert_eq!(bf[0].1.severity, Severity::Low);
    assert!(bf[0].1.title.contains(": 5 attempts"), "{}", bf[0].1.title);
    // The alert names the session of the attempt that crossed the threshold.
    assert_eq!(bf[0].1.sessions, vec![sid2.clone()]);
    h.finish().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Rate caps
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_caps_defer_count_and_release() {
    let env = support::test_env(105);
    let cfg = sa::config(json!({
        "rate_caps": { "window_secs": 60, "per_rule": 2, "global": 3 }
    }));
    let mut h = sa::builder(env.clone(), cfg).start().await.unwrap();
    let decoy = support::decoy_id(&env);
    let mut n = 0u64;
    // Window 0: five critical alerts (per-rule cap 2), then two high ones (global cap 3).
    for i in 0..5i64 {
        n += 1;
        let ev = sa::internal(sa::event(
            Dataset::Http,
            &support::session_id(&env),
            &format!("192.0.2.{}", 50 + i),
            &decoy,
            i,
            n,
        ));
        h.send_event(&ev, FARM).await.unwrap();
    }
    for i in 0..2i64 {
        n += 1;
        let ev = sa::inject(
            sa::event(
                Dataset::Http,
                &support::session_id(&env),
                &format!("198.51.100.{}", 50 + i),
                &decoy,
                5 + i,
                n,
            ),
            json!({ "trip": "tok_rate" }),
        );
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    let p = h.published();
    assert_eq!(sa::of_rule(&p, "crit.internal-decoy").len(), 2);
    assert_eq!(sa::of_rule(&p, "high.honeytoken-trip").len(), 1);
    assert_eq!(sa::counter(&h, "rate_capped_rule"), 3);
    assert_eq!(sa::counter(&h, "rate_capped_global"), 1);
    let notices = sa::of_rule(&p, "pipeline.alert-rate-cap");
    assert_eq!(notices.len(), 2, "{notices:#?}");
    assert!(
        notices
            .iter()
            .any(|(_, a)| a.reasons.contains(&"cap: per-rule".to_owned())
                && a.title.contains("crit.internal-decoy"))
    );
    assert!(
        notices
            .iter()
            .any(|(_, a)| a.reasons.contains(&"cap: global".to_owned())
                && a.title.contains("high.honeytoken-trip"))
    );

    // Window 1: an event that raises nothing releases the queue, most severe first, within
    // the caps: two critical ones and the high one.
    n += 1;
    let ev = sa::event(
        Dataset::Http,
        &support::session_id(&env),
        "203.0.113.1",
        &decoy,
        61,
        n,
    );
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    let p = h.published();
    assert_eq!(sa::of_rule(&p, "crit.internal-decoy").len(), 4);
    assert_eq!(sa::of_rule(&p, "high.honeytoken-trip").len(), 2);
    assert_eq!(sa::counter(&h, "rate_cap_released"), 3);

    // Window 2: the last one.
    n += 1;
    let ev = sa::event(
        Dataset::Http,
        &support::session_id(&env),
        "203.0.113.1",
        &decoy,
        121,
        n,
    );
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    let p = h.published();
    assert_eq!(sa::of_rule(&p, "crit.internal-decoy").len(), 5);
    assert_eq!(sa::counter(&h, "rate_cap_released"), 4);
    assert_eq!(sa::counter(&h, "rate_cap_dropped"), 0);
    // Every deferred alert kept its key: five distinct opened records.
    let keys: BTreeSet<String> = sa::of_rule(&p, "crit.internal-decoy")
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(keys.len(), 5);
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_lower_alerts_cannot_hold_back_a_critical_one() {
    let env = support::test_env(106);
    let cfg = sa::config(json!({
        "rate_caps": { "window_secs": 60, "per_rule": 100, "global": 2 }
    }));
    let mut h = sa::builder(env.clone(), cfg).start().await.unwrap();
    let decoy = support::decoy_id(&env);
    for i in 0..4i64 {
        let ev = sa::inject(
            sa::event(
                Dataset::Http,
                &support::session_id(&env),
                &format!("198.51.100.{}", 60 + i),
                &decoy,
                i,
                i as u64 + 1,
            ),
            json!({ "trip": "tok_flood" }),
        );
        h.send_event(&ev, FARM).await.unwrap();
    }
    let ev = sa::internal(sa::event(
        Dataset::Http,
        &support::session_id(&env),
        "192.0.2.60",
        &decoy,
        4,
        5,
    ));
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    assert_eq!(sa::of_rule(&h.published(), "high.honeytoken-trip").len(), 2);
    assert!(sa::of_rule(&h.published(), "crit.internal-decoy").is_empty());

    // Next window: room for two; the critical alert goes first.
    let ev = sa::event(
        Dataset::Http,
        &support::session_id(&env),
        "203.0.113.2",
        &decoy,
        61,
        6,
    );
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    assert_eq!(sa::of_rule(&h.published(), "crit.internal-decoy").len(), 1);
    assert_eq!(sa::of_rule(&h.published(), "high.honeytoken-trip").len(), 3);
    h.finish().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Hostile input
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crafted_values_are_bounded_and_never_interpreted() {
    let env = support::test_env(107);
    let mut h = sa::builder(env.clone(), sa::config(json!({})))
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let mut ev = sa::internal(sa::event(
        Dataset::Http,
        &support::session_id(&env),
        "192.0.2.70",
        &decoy,
        0,
        1,
    ));
    let crafted = format!(
        "{{{{source.ip}}}}\u{1f}(none)\u{202e}evil\u{0}\r\n{}",
        "A".repeat(10_000)
    );
    ev.user.get_or_insert_with(Default::default).name = Some(crafted);
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    let p = h.published();
    let crit = sa::of_rule(&p, "crit.internal-decoy");
    assert_eq!(crit.len(), 1);
    let a = &crit[0].1;
    // The template value is shown, not expanded.
    assert!(a.title.contains("{{source.ip}}"), "{}", a.title);
    for text in std::iter::once(&a.title).chain(a.reasons.iter()) {
        assert!(
            !text
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}')),
            "{text:?}"
        );
    }
    assert!(a.title.chars().count() <= 257);
    assert!(a.reasons.len() <= 16);
    assert!(a.reasons.iter().all(|r| r.chars().count() <= 513));
    h.finish().await.unwrap();
}

/// The victim's alerts, by rule, in a run where `attacker` events come first.
async fn victim_alerts(seed: u64, attacker: bool) -> BTreeMap<String, Vec<String>> {
    let env = support::test_env(seed);
    let mut h = sa::builder(env.clone(), sa::config(json!({})))
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let (victim_ip, victim_sid) = ("192.0.2.80", support::session_id(&env));
    let mut n = 0u64;
    if attacker {
        let attacker_sid = support::session_id(&env);
        // Every attacker-controlled field tries to look like the victim's key parts: the
        // missing-value marker, the victim's address and decoy, separators, array joins,
        // over-long values, and the pipeline's own blocks.
        let names = [
            "(none)".to_owned(),
            victim_ip.to_owned(),
            format!("{decoy}\u{1f}{victim_ip}"),
            format!("{decoy},{victim_ip}"),
            format!("{victim_ip}{}", "9".repeat(5000)),
        ];
        for (i, name) in names.iter().enumerate() {
            n += 1;
            let mut ev = sa::inject(
                sa::internal(sa::event(
                    Dataset::Http,
                    &attacker_sid,
                    "198.51.100.80",
                    &decoy,
                    i as i64,
                    n,
                )),
                json!({ "trip": "tok_attacker" }),
            );
            ev.user.get_or_insert_with(Default::default).name = Some(name.clone());
            ev.user_agent.get_or_insert_with(Default::default).original = Some(name.clone());
            let mut v = serde_json::to_value(&ev).unwrap();
            v["rshoney"]["source"] = json!({ "known_scanner": true, "own_tooling": true });
            v["source"]["domain"] = json!(name);
            h.send_raw(serde_json::to_vec(&v).unwrap(), FARM)
                .await
                .unwrap();
        }
    }
    n += 1;
    let ev = sa::inject(
        sa::internal(sa::event(
            Dataset::Http,
            &victim_sid,
            victim_ip,
            &decoy,
            10,
            n,
        )),
        json!({ "trip": "tok_victim" }),
    );
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, a) in sa::alerts(&h.published()) {
        if a.sessions.contains(&victim_sid) && k.ends_with(":opened") {
            assert!(!a.sessions.iter().any(|s| s != &victim_sid), "{a:#?}");
            out.entry(a.rule.clone()).or_default().push(a.title.clone());
        }
    }
    h.finish().await.unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crafted_keys_cannot_suppress_someone_elses_alert() {
    let alone = victim_alerts(108, false).await;
    let attacked = victim_alerts(108, true).await;
    assert!(alone.contains_key("crit.internal-decoy"), "{alone:#?}");
    assert!(alone.contains_key("high.honeytoken-trip"), "{alone:#?}");
    assert_eq!(alone, attacked);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_secret_reaches_alerts_logs_or_metrics() {
    let logs = support::logs();
    let env = support::test_env(109);
    let mut h = sa::builder(env.clone(), sa::config(json!({})))
        .start()
        .await
        .unwrap();
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    for i in 0..6u64 {
        let ev = sa::internal(sa::credential(
            "admin",
            support::SAMPLE_PASSWORD,
            &sid,
            "192.0.2.90",
            &decoy,
            i as i64,
            i + 1,
        ));
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    let p = h.published();
    let found = rules(&p);
    for r in [
        "crit.internal-decoy",
        "low.bruteforce",
        "low.credential-attempt",
    ] {
        assert!(found.contains(r), "{r}: {found:?}");
    }
    let probe = &sa::of_rule(&p, "low.credential-attempt")[0].1;
    assert!(probe.title.contains("as admin"), "{}", probe.title);
    let secret = support::SAMPLE_PASSWORD.as_bytes();
    for (k, a) in sa::alerts(&h.derived()) {
        let bytes = serde_json::to_vec(&a).unwrap();
        assert!(!support::contains(&bytes, secret), "{k}: {a:#?}");
    }
    let m = h.metrics().unwrap();
    assert!(!support::contains(m.render().as_bytes(), secret));
    let snap = h
        .state_backend()
        .load_latest()
        .await
        .unwrap()
        .and_then(|c| c.stage_state("alert", 0).map(|s| s.data.clone()))
        .unwrap_or_default();
    assert!(!support::contains(&snap, secret));
    assert_eq!(
        m.stage("alert")
            .panics
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    h.finish().await.unwrap();
    assert!(!logs.bytes().is_empty());
    assert!(!support::contains(&logs.bytes(), secret));
}

fn hostile_text() -> impl Strategy<Value = String> {
    prop_oneof![
        "(?s).{0,200}",
        "[\\x00-\\x1f,{}()\u{202e}]{0,40}",
        Just("{{source.ip}}".to_owned()),
        Just("(none)".to_owned()),
        Just("\u{1f}".to_owned()),
        Just("A".repeat(5000)),
    ]
}

fn hostile_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<f64>().prop_map(|f| json!(f)),
        hostile_text().prop_map(Value::String),
    ];
    leaf.prop_recursive(5, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(hostile_text(), inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

#[derive(Debug, Clone)]
struct Hostile {
    name: String,
    url: String,
    ua: String,
    extra: Value,
    link: (String, String, f64),
    finding: String,
    internal: bool,
}

fn hostile() -> impl Strategy<Value = Hostile> {
    (
        hostile_text(),
        hostile_text(),
        hostile_text(),
        hostile_json(),
        (hostile_text(), hostile_text(), any::<f64>()),
        hostile_text(),
        any::<bool>(),
    )
        .prop_map(|(name, url, ua, extra, link, finding, internal)| Hostile {
            name,
            url,
            ua,
            extra,
            link,
            finding,
            internal,
        })
}

async fn run_hostile(cases: Vec<Hostile>, raw: Vec<Vec<u8>>) {
    let env = support::test_env(110);
    let mut h = sa::builder(env.clone(), sa::config(json!({})))
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    for (i, c) in cases.iter().enumerate() {
        let mut ev = sa::event(
            Dataset::Http,
            &support::session_id(&env),
            &format!("192.0.2.{}", i % 250),
            &decoy,
            i as i64,
            i as u64 + 1,
        );
        if c.internal {
            ev = sa::internal(ev);
        }
        ev.user.get_or_insert_with(Default::default).name = Some(c.name.clone());
        ev.user_agent.get_or_insert_with(Default::default).original = Some(c.ua.clone());
        ev.url.get_or_insert_with(Default::default).original = Some(c.url.clone());
        let ev = sa::inject(
            ev,
            json!({
                "trip": c.name,
                "finding": c.finding,
                "link": { "type": c.link.0, "from": c.link.1, "to": c.name, "strength": c.link.2 },
            }),
        );
        let mut v = serde_json::to_value(&ev).unwrap();
        v["rshoney"]["hostile"] = c.extra.clone();
        v["rshoney"]["source"] = c.extra.clone();
        h.send_raw(serde_json::to_vec(&v).unwrap(), FARM)
            .await
            .unwrap();
    }
    for r in raw {
        h.send_raw(r, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    let m = h.metrics().unwrap();
    let st = m.stage("alert");
    assert_eq!(st.panics.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert_eq!(st.failures.load(std::sync::atomic::Ordering::Relaxed), 0);
    for (_, a) in sa::alerts(&h.derived()) {
        for text in std::iter::once(&a.title)
            .chain(a.reasons.iter())
            .chain(std::iter::once(&a.rule))
        {
            assert!(!text.chars().any(char::is_control), "{text:?}");
        }
        assert!(a.title.chars().count() <= 257);
    }
    h.finish().await.unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 6,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn hostile_values_never_panic(
        cases in prop::collection::vec(hostile(), 1..5),
        raw in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..256), 0..3),
    ) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(run_hostile(cases, raw));
    }
}

// ---------------------------------------------------------------------------------------------
// Bounded state
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn state_stays_bounded_under_a_flood_of_distinct_keys() {
    let env = support::test_env(111);
    let cfg = sa::config(json!({
        "rate_caps": { "window_secs": 60, "per_rule": 50, "global": 100, "max_deferred": 50 }
    }));
    let mut h = sa::builder(env.clone(), cfg).start().await.unwrap();
    let decoy = support::decoy_id(&env);
    let sid = support::session_id(&env);
    let snapshot_len = |h: &Harness| {
        let state = h.state_backend().clone();
        async move {
            state
                .load_latest()
                .await
                .unwrap()
                .and_then(|c| c.stage_state("alert", 0).map(|s| s.data.len()))
                .unwrap_or(0)
        }
    };
    let mut sizes = Vec::new();
    let mut n = 0u64;
    for round in 0..3u64 {
        for _ in 0..500 {
            n += 1;
            let ip = format!("10.{}.{}.{}", n / 62_500, (n / 250) % 250, n % 250);
            let ev = sa::internal(sa::event(Dataset::Http, &sid, &ip, &decoy, 0, n));
            h.send_event(&ev, FARM).await.unwrap();
        }
        h.settle().await.unwrap();
        h.checkpoint().await.unwrap();
        sizes.push(snapshot_len(&h).await);
        let open = h
            .metrics()
            .unwrap()
            .stage_custom_gauge
            .get(&["alert", "open_alerts"])
            .unwrap_or(0.0);
        assert!(open <= 300.0, "round {round}: {open} open alerts");
        let queue = h
            .metrics()
            .unwrap()
            .stage_custom_gauge
            .get(&["alert", "rate_cap_queue"])
            .unwrap_or(0.0);
        assert!(queue <= 50.0, "round {round}: queue {queue}");
    }
    // Past the engine's limits (300 open alerts), the snapshot stops growing.
    assert!(sizes[0] > 0);
    assert!(
        sizes[2] <= sizes[1] + sizes[1] / 10,
        "snapshot sizes {sizes:?}"
    );
    assert!(sa::counter(&h, "rate_cap_dropped") > 1000);
    h.finish().await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// Snapshot, restore, kill
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn windows_and_deduplication_survive_a_restart() {
    let env = support::test_env(112);
    let state = MemoryStateBackend::new();
    let (events, derived, published) = (
        MemoryEventStore::new(100_000),
        MemoryDerivedStore::new(100_000),
        MemoryPublisher::new(100_000),
    );
    let harness = || {
        sa::builder(env.clone(), sa::config(json!({})))
            .state(state.clone())
            .sinks(events.clone(), derived.clone(), published.clone())
    };
    let (sid, decoy) = (support::session_id(&env), support::decoy_id(&env));
    let mut h = harness().start().await.unwrap();
    for i in 0..3u64 {
        let ev = sa::credential(
            "admin",
            &format!("g{i}"),
            &sid,
            "192.0.2.100",
            &decoy,
            i as i64,
            i + 1,
        );
        h.send_event(&ev, FARM).await.unwrap();
    }
    let ev = sa::internal(sa::event(
        Dataset::Http,
        &support::session_id(&env),
        "192.0.2.101",
        &decoy,
        3,
        10,
    ));
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    h.finish().await.unwrap();
    assert!(sa::of_rule(&published.records(), "low.bruteforce").is_empty());
    assert_eq!(
        sa::of_rule(&published.records(), "crit.internal-decoy").len(),
        1
    );
    let cp = state.load_latest().await.unwrap().unwrap();
    assert!(cp.stage_state("alert", 0).is_some());

    let mut h = harness().start().await.unwrap();
    for i in 3..5u64 {
        let ev = sa::credential(
            "admin",
            &format!("g{i}"),
            &sid,
            "192.0.2.100",
            &decoy,
            i as i64,
            i + 1,
        );
        h.send_event(&ev, FARM).await.unwrap();
    }
    let ev = sa::internal(sa::event(
        Dataset::Http,
        &support::session_id(&env),
        "192.0.2.101",
        &decoy,
        6,
        11,
    ));
    h.send_event(&ev, FARM).await.unwrap();
    h.settle().await.unwrap();
    // The threshold window carried over; the open alert still deduplicates.
    assert_eq!(sa::of_rule(&published.records(), "low.bruteforce").len(), 1);
    assert_eq!(
        sa::of_rule(&published.records(), "crit.internal-decoy").len(),
        1
    );
    h.finish().await.unwrap();
}

fn workload() -> Vec<Vec<u8>> {
    let env = TestEnv::new(TEST_START_UNIX_SECS, 23);
    let decoys = [support::decoy_id(&env), support::decoy_id(&env)];
    let mut out = Vec::new();
    let mut n = 0u64;
    for s in 0..30usize {
        let sid = support::session_id(&env);
        let ip = format!("203.0.113.{}", s % 9);
        let decoy = &decoys[s % 2];
        let base = (s * 13) as i64;
        n += 1;
        let mut ev = sa::event(Dataset::Http, &sid, &ip, decoy, base, n);
        if s % 2 == 0 {
            ev = sa::internal(ev);
        }
        if s % 5 == 0 {
            ev = sa::inject(ev, json!({ "trip": format!("tok_{s}") }));
            ev.rshoney.novelty = Some(0.97);
        }
        out.push(serde_json::to_vec(&ev).unwrap());
        for j in 0..3usize {
            n += 1;
            let pw = format!("Pw-{s}-{j}");
            let ev = sa::credential("admin", &pw, &sid, &ip, decoy, base + 1 + j as i64, n);
            out.push(serde_json::to_vec(&ev).unwrap());
        }
    }
    out
}

fn stream(name: &str, subjects: &[&str]) -> StreamSpec {
    StreamSpec {
        name: name.into(),
        subjects: subjects.iter().map(|s| (*s).to_owned()).collect(),
        max_age_secs: 0,
        max_bytes: 0,
        max_messages: 0,
        max_message_bytes: 0,
        replicas: 1,
        duplicate_window_secs: 120,
        storage: StorageKind::Memory,
    }
}

async fn loaded_bus(msgs: &[Vec<u8>]) -> (Arc<MemoryBus>, Arc<TestEnv>) {
    let benv = Arc::new(TestEnv::new(TEST_START_UNIX_SECS, 98));
    let bus = Arc::new(MemoryBus::new(benv.clone(), Telemetry::default()));
    bus.provision(&Topology {
        streams: vec![
            stream("EVENTS", &["rsh.farm.>"]),
            stream("QUARANTINE", &["rsh.dlq.>"]),
        ],
        consumers: vec![ConsumerSpec {
            stream: "EVENTS".into(),
            name: "ingest".into(),
            filter_subjects: vec![],
            ack_wait_ms: 30_000,
            max_deliveries: 50,
            dead_letter_subject: Some("rsh.dlq.ingest".into()),
            max_ack_pending: 100_000,
        }],
        ..Default::default()
    })
    .await
    .unwrap();
    for (i, p) in msgs.iter().enumerate() {
        bus.publish(
            OutboundMessage::new("rsh.farm.events", p.clone())
                .producer_id(FARM)
                .schema_version("1")
                .idempotency_key(format!("m{i}")),
        )
        .await
        .unwrap();
    }
    (bus, benv)
}

#[derive(Clone)]
struct Stores {
    events: MemoryEventStore,
    derived: MemoryDerivedStore,
    published: MemoryPublisher,
    state: MemoryStateBackend,
}

impl Stores {
    fn new() -> Self {
        Self {
            events: MemoryEventStore::new(1_000_000),
            derived: MemoryDerivedStore::new(1_000_000),
            published: MemoryPublisher::new(1_000_000),
            state: MemoryStateBackend::new(),
        }
    }
}

async fn start(bus: &Arc<MemoryBus>, stores: &Stores, batch: usize) -> Pipeline {
    let consumer = bus.bind_consumer("EVENTS", "ingest").await.unwrap();
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(TEST_START_UNIX_SECS + 60, 5));
    PipelineBuilder::new(env)
        .registry(sa::registry())
        .stage_configs(BTreeMap::from([(
            "alert".to_owned(),
            sa::config(json!({ "emit": { "updated": true } })),
        )]))
        .config(PipelineConfig {
            lanes: 4,
            tick_interval_ms: 0,
            checkpoint_interval_ms: 15,
            fetch_wait_ms: 5,
            fetch_batch: batch,
            ..PipelineConfig::default()
        })
        .state(Arc::new(stores.state.clone()))
        .sinks(Sinks {
            events: Some(Arc::new(stores.events.clone())),
            derived: Some(Arc::new(stores.derived.clone())),
            publisher: Some(Arc::new(stores.published.clone())),
        })
        .start(Box::new(BusSource::new(vec![consumer])))
        .await
        .unwrap()
}

async fn complete(p: Pipeline, stores: &Stores, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let s = p.status();
        if stores.events.len() >= n && s.in_flight == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "not complete: {s:?}, stored {}",
            stores.events.len()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    p.checkpoint().await.unwrap();
    p.drain(Duration::from_secs(30)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kill_and_restart_give_the_same_alert_ids_and_keys() {
    let msgs = workload();
    let n = msgs.len();
    let (bus, _) = loaded_bus(&msgs).await;
    let reference = Stores::new();
    let p = start(&bus, &reference, 64).await;
    complete(p, &reference, n).await;
    let ref_alerts = sa::alerts(&reference.published.records());
    assert!(ref_alerts.len() >= 20, "{}", ref_alerts.len());
    let ref_rules: BTreeSet<String> = ref_alerts.iter().map(|(_, a)| a.rule.clone()).collect();
    for r in [
        "crit.internal-decoy",
        "high.honeytoken-trip",
        "med.high-novelty",
        "low.credential-attempt",
    ] {
        assert!(ref_rules.contains(r), "{r}: {ref_rules:?}");
    }

    let mut seed: u64 = 0xa1e7;
    let mut next = |m: u64| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % m
    };
    for round in 0..3 {
        let (bus, benv) = loaded_bus(&msgs).await;
        let run = Stores::new();
        let kills = 1 + next(3);
        for _ in 0..kills {
            let batch = 1 + next(32) as usize;
            let p = start(&bus, &run, batch).await;
            let target = run.events.len() + 1 + next((n / 3) as u64) as usize;
            let deadline = Instant::now() + Duration::from_secs(30);
            while run.events.len() < target.min(n) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            if next(2) == 0 {
                tokio::time::sleep(Duration::from_millis(next(20))).await;
            }
            p.kill().await;
            benv.advance(Duration::from_secs(31));
        }
        let p = start(&bus, &run, 1 + next(32) as usize).await;
        complete(p, &run, n).await;
        assert_eq!(run.derived.conflicts(), 0, "round {round}");
        assert_eq!(
            run.derived.by_key(),
            reference.derived.by_key(),
            "round {round}: derived"
        );
        assert_eq!(
            run.published.by_key(),
            reference.published.by_key(),
            "round {round}: published"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

async fn run_samples(builder: rsh_workers::harness::HarnessBuilder) -> Harness {
    let mut h = builder.start().await.unwrap();
    for (i, ev) in support::samples().into_iter().enumerate() {
        let mut ev = ev;
        ev.event.id = Some(format!("{:032x}", i + 1));
        if i % 2 == 0 {
            ev = sa::internal(ev);
        }
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    h.checkpoint().await.unwrap();
    h
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_rules_the_stage_changes_nothing() {
    let without = run_samples(Harness::builder().env(support::test_env(113))).await;
    let empty = run_samples(
        Harness::builder()
            .env(support::test_env(113))
            .stage_config("alert", json!({})),
    )
    .await;
    let disabled = run_samples(Harness::builder().env(support::test_env(113)).selection(
        StageSelection {
            only: None,
            disabled: vec!["alert".into()],
        },
    ))
    .await;
    for h in [&without, &empty] {
        assert!(sa::alerts(&h.derived()).is_empty());
        assert_eq!(
            h.derived_store().by_key(),
            disabled.derived_store().by_key()
        );
        assert_eq!(h.publisher().by_key(), disabled.publisher().by_key());
        assert_eq!(h.event_store().by_key(), disabled.event_store().by_key());
    }
    for h in [without, empty, disabled] {
        h.finish().await.unwrap();
    }
}

/// A keyed-document store that can be taken down.
struct Outage {
    inner: MemoryCasActorStateStore,
    down: AtomicBool,
}

impl Outage {
    fn answer(&self) -> Result<(), PortError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable("down".into()));
        }
        Ok(())
    }
}

impl ActorStateStore for Outage {
    fn get<'a>(
        &'a self,
        ns: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            self.answer()?;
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
        Box::pin(async move {
            self.answer()?;
            self.inner.put(ns, key, value, ttl).await
        })
    }
    fn delete<'a>(&'a self, ns: &'a str, key: &'a str) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            self.answer()?;
            self.inner.delete(ns, key).await
        })
    }
    fn keys<'a>(
        &'a self,
        ns: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<String>, PortError>> {
        Box::pin(async move {
            self.answer()?;
            self.inner.keys(ns, limit).await
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_seen_memory_outlives_the_checkpoints_through_the_store() {
    let env = support::test_env(61);
    let decoy = support::decoy_id(&env);
    let docs = Arc::new(Outage {
        inner: MemoryCasActorStateStore::new(env.clone()),
        down: AtomicBool::new(false),
    });
    let run = |state: MemoryStateBackend| {
        sa::builder(env.clone(), sa::config(json!({})))
            .services(Services::new().with(AlertStateStore(docs.clone())))
            .state(state)
    };
    let used = |tool: &str, n: u64| {
        let session = support::session_id(&env);
        let mut ev = sa::event(Dataset::Http, &session, "192.0.2.50", &decoy, n as i64, n);
        ev.attribution_mut().tool = Some(Some(tool.into()));
        ev
    };
    // Sends one use of `tool`; whether it was reported as new.
    let new_tool = async |h: &mut Harness, tool: &str, n: u64| {
        h.send_event(&used(tool, n), FARM).await.unwrap();
        h.settle().await.unwrap();
        !sa::of_rule(&h.derived(), "high.new-tool").is_empty()
    };

    let mut h = run(MemoryStateBackend::new()).start().await.unwrap();
    assert!(new_tool(&mut h, "illustrative-tool-a", 1).await);
    h.finish().await.unwrap();

    // No checkpoint at all (a new pipeline name, a discarded state): the store remembers.
    let mut h = run(MemoryStateBackend::new()).start().await.unwrap();
    assert!(!new_tool(&mut h, "illustrative-tool-a", 2).await);
    assert!(sa::counter(&h, "state_reloaded") >= 1);
    h.finish().await.unwrap();

    // The store is down while a second tool is first seen, and the worker is killed: the
    // write is in the checkpoint and goes out after the restart.
    let state = MemoryStateBackend::new();
    let mut h = run(state.clone()).start().await.unwrap();
    docs.down.store(true, Ordering::SeqCst);
    assert!(new_tool(&mut h, "illustrative-tool-b", 3).await);
    h.checkpoint().await.unwrap();
    h.checkpoint().await.unwrap();
    h.kill().await;
    docs.down.store(false, Ordering::SeqCst);
    let h = run(state).start().await.unwrap();
    h.checkpoint().await.unwrap();
    h.finish().await.unwrap();

    let mut h = run(MemoryStateBackend::new()).start().await.unwrap();
    assert!(!new_tool(&mut h, "illustrative-tool-b", 4).await);
    h.finish().await.unwrap();

    // Without the store's memory the tool is new again (the checks above mean something).
    let empty = Arc::new(MemoryCasActorStateStore::new(env.clone()));
    let mut h = run(MemoryStateBackend::new())
        .services(Services::new().with(AlertStateStore(empty)))
        .start()
        .await
        .unwrap();
    assert!(new_tool(&mut h, "illustrative-tool-b", 5).await);
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_notifications_are_released_as_digests_once_across_restarts() {
    let env = support::test_env(62);
    let decoy = support::decoy_id(&env);
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("engine.yaml");
    // One destination over its rate limit, one on a daily schedule.
    std::fs::write(
        &engine,
        "destinations:\n\
         - { name: siem, min_severity: low, rate_limit: { max: 1, per: 10m } }\n\
         - { name: mail, min_severity: low, digest: { every: 1d } }\n",
    )
    .unwrap();
    let state = MemoryStateBackend::new();
    let (events, derived, published) = (
        MemoryEventStore::new(10_000),
        MemoryDerivedStore::new(10_000),
        MemoryPublisher::new(10_000),
    );
    let harness = || {
        let cfg = sa::config(json!({
            "engine_file": engine,
            "digests": { "flush_every_secs": 3600 },
        }));
        sa::builder(env.clone(), cfg)
            .state(state.clone())
            .sinks(events.clone(), derived.clone(), published.clone())
            .configure(|c| c.lanes = 1)
    };
    let digests = || {
        sa::alerts(&derived.records())
            .into_iter()
            .filter(|(_, a)| a.rule == "pipeline.alert-digest")
            .map(|(_, a)| {
                let destination = a
                    .reasons
                    .iter()
                    .find_map(|r| r.strip_prefix("destination: "))
                    .unwrap_or_default()
                    .to_owned();
                (destination, a.count)
            })
            .collect::<BTreeSet<_>>()
    };
    let tick = async |h: &Harness| {
        h.tick().await.unwrap();
        h.checkpoint().await.unwrap();
    };

    let mut h = harness().start().await.unwrap();
    for n in 0..4u64 {
        let session = support::session_id(&env);
        let mut ev = sa::event(
            Dataset::Http,
            &session,
            "192.0.2.60",
            &decoy,
            n as i64,
            n + 1,
        );
        ev.attribution_mut().tool = Some(Some(format!("illustrative-tool-{n}")));
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    tick(&h).await;
    assert_eq!(digests(), BTreeSet::new(), "both windows are open");
    h.finish().await.unwrap();

    // The held notifications come back with the engine state.
    let h = harness().start().await.unwrap();
    env.advance(Duration::from_secs(1200));
    tick(&h).await;
    let rate_limited: BTreeSet<(String, u64)> = [("siem".to_owned(), 3)].into();
    assert!(
        sa::wait_until(|| digests() == rate_limited).await,
        "{:?}",
        digests()
    );
    // The hourly release does not wait for the destination's own schedule.
    env.advance(Duration::from_secs(3600));
    tick(&h).await;
    let both: BTreeSet<(String, u64)> = [("siem".to_owned(), 3), ("mail".to_owned(), 4)].into();
    assert!(
        sa::wait_until(|| digests() == both).await,
        "{:?}",
        digests()
    );
    h.finish().await.unwrap();

    let h = harness().start().await.unwrap();
    env.advance(Duration::from_secs(7200));
    tick(&h).await;
    assert_eq!(digests(), both);
    assert_eq!(sa::counter(&h, "digests_released"), 0);
    h.finish().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_alert_muted_at_opening_is_raised_once_the_mute_is_over() {
    let env = support::test_env(120);
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("muted-engine.yaml");
    let base = std::fs::read_to_string(sa::fixture("illustrative-engine.yaml")).unwrap();
    // Silent for the first ten minutes of the test clock.
    std::fs::write(
        &engine,
        format!(
            "{base}mutes:\n  - id: quiet\n    reason: test\n    scope: global\n    \
             silent: true\n    expires_at: \"2026-12-14T03:25:00Z\"\n"
        ),
    )
    .unwrap();
    // Even with re-notifications left out, the alert's first notification is raised.
    let cfg = sa::config(json!({ "engine_file": engine, "emit": { "renotified": false } }));
    let mut h = sa::builder(env.clone(), cfg).start().await.unwrap();
    let decoy = support::decoy_id(&env);
    let touch = |secs: i64, n: u64| {
        let sid = support::session_id(&env);
        sa::internal(sa::event(
            Dataset::Http,
            &sid,
            "192.0.2.10",
            &decoy,
            secs,
            n,
        ))
    };
    let muted = |h: &Harness| -> Vec<(String, bool)> {
        sa::of_rule(&h.derived(), "crit.internal-decoy")
            .into_iter()
            .map(|(k, a)| (k.rsplit(':').next().unwrap().to_owned(), a.muted))
            .collect()
    };
    h.send_event(&touch(1, 1), FARM).await.unwrap();
    h.settle().await.unwrap();
    assert_eq!(muted(&h), [("opened".to_owned(), true)]);
    env.advance(Duration::from_secs(700));
    h.send_event(&touch(700, 2), FARM).await.unwrap();
    h.settle().await.unwrap();
    assert_eq!(
        muted(&h),
        [("opened".to_owned(), true), ("1".to_owned(), false)]
    );
    h.finish().await.unwrap();
}

#[tokio::test]
async fn bad_configuration_is_rejected_at_registration() {
    let dir = tempfile::tempdir().unwrap();
    let broken_rules = dir.path().join("broken-rules.yaml");
    std::fs::write(&broken_rules, "format: 1\nrules: [ { id: x, when: 3 } ]\n").unwrap();
    let broken_engine = dir.path().join("broken-engine.yaml");
    std::fs::write(&broken_engine, "no_such_setting: true\n").unwrap();
    let bad_mute = dir.path().join("bad-mute.yaml");
    std::fs::write(
        &bad_mute,
        "mutes:\n  - id: m1\n    reason: \"\"\n    scope: { rules: [no.such-rule] }\n    expires_at: \"2000-01-01T00:00:00Z\"\n",
    )
    .unwrap();
    let rules = sa::fixture("illustrative-rules.yaml");
    let cases = [
        (
            "missing rules file",
            json!({ "rules_file": dir.path().join("absent.yaml") }),
        ),
        ("broken rules", json!({ "rules_file": broken_rules })),
        (
            "broken engine",
            json!({ "rules_file": rules, "engine_file": broken_engine }),
        ),
        (
            "bad mute",
            json!({ "rules_file": rules, "engine_file": bad_mute }),
        ),
        (
            "engine without rules",
            json!({ "engine_file": sa::fixture("illustrative-engine.yaml") }),
        ),
        (
            "unknown key",
            json!({ "rules_file": rules, "no_such_key": 1 }),
        ),
        (
            "unknown nested key",
            json!({ "rules_file": rules, "rate_caps": { "perrule": 3 } }),
        ),
        (
            "zero cap",
            json!({ "rules_file": rules, "rate_caps": { "per_rule": 0 } }),
        ),
        (
            "zero window",
            json!({ "rules_file": rules, "rate_caps": { "window_secs": 0 } }),
        ),
        (
            "override of an unknown rule",
            json!({ "rules_file": rules, "rate_caps": { "per_rule_overrides": { "no.such-rule": 3 } } }),
        ),
        (
            "zero documents",
            json!({ "rules_file": rules, "inputs": { "max_documents_per_item": 0 } }),
        ),
        (
            "zero title",
            json!({ "rules_file": rules, "text": { "max_title_chars": 0 } }),
        ),
        (
            "bad phase",
            json!({ "rules_file": rules, "inputs": { "session_phases": ["finished"] } }),
        ),
    ];
    for (what, cfg) in cases {
        let b = sa::builder(support::test_env(114), cfg.clone());
        let err = b.pipeline_builder().check().err();
        let msg = err.map(|e| e.to_string()).unwrap_or_default();
        assert!(msg.contains("alert"), "{what}: {cfg} → {msg:?}");
        assert!(b.start().await.is_err(), "{what}: start");
    }
    // The good configuration passes, with an override of a rule that exists.
    let ok = sa::config(json!({ "rate_caps": { "per_rule_overrides": { "low.bruteforce": 5 } } }));
    sa::builder(support::test_env(114), ok)
        .pipeline_builder()
        .check()
        .unwrap();
}

/// docs/05 and docs/06: an exploit's severity follows what the organisation runs, with the
/// shipped rule pack, and not knowing is told apart from not running it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exploits_severity_follows_the_organisations_exposure() {
    let env = support::test_env(77);
    let docs: Arc<dyn ActorStateStore> = Arc::new(MemoryCasActorStateStore::new(env.clone()));
    for (flaw, product_run, exposed) in [
        ("CVE-2026-0001", true, 0),
        ("CVE-2026-0002", false, 0),
        ("CVE-2026-0003", true, 3),
    ] {
        let doc = json!({"product_run": product_run, "exposed_assets": exposed,
                         "internet_facing_assets": 0});
        docs.put(
            ESTATE_NAMESPACE,
            flaw,
            serde_json::to_vec(&doc).unwrap().into(),
            None,
        )
        .await
        .unwrap();
    }
    let pack = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../rsh-alert/rules/default.yaml"
    );
    let mut h = sa::builder(env.clone(), json!({ "rules_file": pack }))
        .services(Services::new().with(EstateExposureStore(docs)))
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    // The last one has no document: the inventory cannot answer for it.
    for n in 1..=4_u64 {
        let mut ev = sa::event(
            Dataset::Http,
            &support::session_id(&env),
            &format!("192.0.2.{n}"),
            &decoy,
            i64::try_from(n).unwrap(),
            n,
        );
        ev.attribution_mut().vuln = Some(vec![format!("CVE-2026-000{n}")]);
        ev.attribution_mut().stage = Some(Some(AttackStage::Execution));
        h.send_event(&ev, FARM).await.unwrap();
    }
    h.settle().await.unwrap();
    let records = h_alerts(&h.derived());
    h.finish().await.unwrap();

    let exploit: BTreeMap<String, (String, Severity)> = records
        .into_iter()
        .filter(|(rule, _, _)| rule.contains("exploit"))
        .map(|(rule, severity, title)| {
            let flaw = (1..=4)
                .map(|n| format!("CVE-2026-000{n}"))
                .find(|f| title.contains(f))
                .unwrap_or_else(|| panic!("{title}"));
            (flaw, (rule, severity))
        })
        .collect();
    let want = |rule: &str, severity| (rule.to_owned(), severity);
    assert_eq!(
        exploit,
        BTreeMap::from([
            (
                "CVE-2026-0001".to_owned(),
                want("med.known-exploit-product-run", Severity::Medium)
            ),
            (
                "CVE-2026-0002".to_owned(),
                want("low.known-exploit-product-not-run", Severity::Low)
            ),
            (
                "CVE-2026-0003".to_owned(),
                want("high.exploit-exposed-assets", Severity::High)
            ),
            (
                "CVE-2026-0004".to_owned(),
                want("med.known-exploit-exposure-unknown", Severity::Medium)
            ),
        ])
    );
}

/// Rule, severity and title of every alert record.
fn h_alerts(records: &[(String, DerivedRecord)]) -> Vec<(String, Severity, String)> {
    sa::alerts(records)
        .into_iter()
        .map(|(_, a)| (a.rule, a.severity, a.title))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// A replay in another order, into the same store
// ---------------------------------------------------------------------------------------------

struct Acked;

#[async_trait]
impl Settle for Acked {
    async fn ack(self: Box<Self>) -> Result<(), String> {
        Ok(())
    }
    async fn nak(self: Box<Self>, _: Duration) -> Result<(), String> {
        Ok(())
    }
    async fn dead_letter(self: Box<Self>, detail: &str) -> Result<(), String> {
        panic!("dead letter: {detail}");
    }
    async fn in_progress(&self) -> Result<(), String> {
        Ok(())
    }
}

/// A source that hands out fixed messages as their `delivery`th delivery, then ends.
struct Redelivered(VecDeque<Incoming>);

impl Redelivered {
    fn new(msgs: &[(u64, Event)], delivery: u32) -> Self {
        let incoming = |(seq, ev): &(u64, Event)| {
            let mut headers = rsh_bus::Headers::new();
            headers.insert(rsh_bus::header::PRODUCER_ID, FARM);
            Incoming {
                payload: serde_json::to_vec(ev).unwrap().into(),
                origin: Origin {
                    subject: format!("rsh.farm.{FARM}"),
                    stream: "EVENTS".into(),
                    consumer: "ingest".into(),
                    stream_sequence: *seq,
                    delivery_count: delivery,
                    published: None,
                    headers,
                },
                producer: FARM.into(),
                id: Some(MessageId {
                    stream: "EVENTS".into(),
                    sequence: *seq,
                }),
                settle: Box::new(Acked),
            }
        };
        Self(msgs.iter().map(incoming).collect())
    }
}

#[async_trait]
impl MessageSource for Redelivered {
    fn describe(&self) -> String {
        "redelivered".into()
    }
    async fn fetch(&mut self, max: usize, _: Duration) -> Result<Fetched, WorkerError> {
        if self.0.is_empty() {
            return Ok(Fetched::End);
        }
        let n = max.min(self.0.len());
        Ok(Fetched::Messages(self.0.drain(..n).collect()))
    }
}

/// A run that is given `msgs` as the `delivery`th delivery, over the stores of `backends`,
/// with its own state (what a run that died before its checkpoint leaves behind).
async fn run_over(backends: &StoreBackends, msgs: &[(u64, Event)], delivery: u32, started: u64) {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(TEST_START_UNIX_SECS + started, started));
    let sinks = StoreSinks::build(backends, env.clone(), &StoreSinkSettings::default()).unwrap();
    let pipeline = PipelineBuilder::new(env)
        .stage_config(
            "alert",
            json!({
                "rules_file": sa::fixture("illustrative-replay-rules.yaml"),
                "engine_file": sa::fixture("illustrative-engine.yaml"),
            }),
        )
        .config(PipelineConfig {
            lanes: 1,
            tick_interval_ms: 0,
            checkpoint_interval_ms: 1_000_000,
            fetch_wait_ms: 1,
            fetch_batch: 1,
            ..PipelineConfig::default()
        })
        .state(Arc::new(MemoryStateBackend::new()))
        .sinks(sinks.sinks())
        .start(Box::new(Redelivered::new(msgs, delivery)))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(60), pipeline.wait())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_run_in_another_order_leaves_the_texts_of_the_later_run() {
    let env = support::test_env(133);
    let backends = StoreBackends::memory(env.clone());
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let attempt = |user: &str, secs: i64, n: u64| {
        sa::credential(user, "pw", &sid, "203.0.113.5", &decoy, secs, n)
    };
    let (alice, bob, carol) = (
        attempt("alice", 0, 1),
        attempt("bob", 1000, 2),
        attempt("carol", 1000, 3),
    );
    let summary = async |backends: &StoreBackends| {
        let rows = backends.state.list_all::<Alert>(vec![], 10).await.unwrap();
        assert_eq!(rows.len(), 1);
        let details = backends
            .state
            .list_all::<AlertDetails>(vec![], 10)
            .await
            .unwrap();
        assert_eq!(rows[0].record.summary, details[0].record.summary);
        assert_eq!(rows[0].record.title, details[0].record.title);
        rows[0].record.summary.clone().unwrap()
    };
    let first = [(1, alice.clone()), (2, bob.clone()), (3, carol.clone())];
    run_over(&backends, &first, 1, 3600).await;
    let stored = summary(&backends).await;
    assert!(stored.contains("bob"), "{stored}");
    // The same messages again, carol before bob: this run renotifies at carol's attempt
    // where the first run did at bob's. Its texts say no more than the stored ones; they
    // stand because its run is the later one.
    let again = [(1, alice), (3, carol), (2, bob)];
    run_over(&backends, &again, 2, 7200).await;
    let after = summary(&backends).await;
    assert!(after.contains("carol"), "{after} (was {stored})");
}
