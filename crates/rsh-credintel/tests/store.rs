//! Aggregates: correctness, and caps under a flood of unique values.

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use common::*;
use rsh_credintel::*;

#[test]
fn top_usernames_and_secrets_per_dimension() {
    let env = test_env();
    let store = Arc::new(InMemoryCredStore::default());
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let engine = CredIntel::new(CredIntelConfig::default(), keys, store.clone());
    let mut admin_hash = None;
    for i in 0..30 {
        let user = if i % 3 == 0 { "admin" } else { "root" };
        let out = engine
            .observe(
                obs_on(&env, ip(1), "dcy_a", "openssh@9.6", user, "123456"),
                &env,
            )
            .expect("observe");
        admin_hash = out.record.secret.secret_hash.clone();
        tick(&env, 30);
    }
    engine
        .observe(
            obs_on(&env, ip(2), "dcy_b", "exchange@2019", "jdoe", "other"),
            &env,
        )
        .expect("observe");
    let from = Timestamp::from_unix_secs(1_797_206_400);
    let to = Timestamp::from_unix_secs(1_797_206_400 + 7200);
    let all = store.query(&Dimension::All, from, to, 5).expect("all");
    assert_eq!(all.attempts, 31);
    assert_eq!(
        all.top_usernames
            .first()
            .map(|e| (e.value.as_str(), e.count)),
        Some(("root", 20))
    );
    assert_eq!(all.top_secrets.first().map(|e| e.count), Some(30));
    assert_eq!(all.top_secrets.first().map(|e| e.value.clone()), admin_hash);
    assert!(all.first_seen <= all.last_seen);
    let decoy_b = store
        .query(&Dimension::Decoy("dcy_b".into()), from, to, 5)
        .expect("decoy");
    assert_eq!(decoy_b.attempts, 1);
    let product = store
        .query(&Dimension::Product("openssh@9.6".into()), from, to, 5)
        .expect("product");
    assert_eq!(product.attempts, 30);
    let src = store
        .query(&Dimension::Source(ip(2)), from, to, 5)
        .expect("source");
    assert_eq!(
        src.top_usernames.first().map(|e| e.value.as_str()),
        Some("jdoe")
    );
    assert!(
        store
            .query(&Dimension::Decoy("nope".into()), from, to, 5)
            .is_none()
    );
    // JSON of a view has no clear secret.
    let json = serde_json::to_string(&all).expect("json");
    assert!(!json.contains("123456"));
    // Retention.
    assert_eq!(store.purge_before(to), 1);
    assert!(store.buckets().is_empty());
}

#[test]
fn caps_hold_under_a_flood_of_unique_values() {
    let env = test_env();
    let limits = StoreLimits {
        bucket_secs: 60,
        max_buckets: 10,
        max_aggregates: 200,
        max_values_per_bucket: 50,
        top_k_capacity: 8,
        max_key_bytes: 16,
        ..StoreLimits::default()
    };
    let store = Arc::new(InMemoryCredStore::new(limits));
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let p = Protector::new(keys, ShapeConfig::default(), IntakeLimits::default());
    for i in 0..20_000u32 {
        let b = i.to_be_bytes();
        let src = IpAddr::V4(Ipv4Addr::new(10, b[1], b[2], b[3]));
        let long_name = format!("{}-{i}", "x".repeat(200));
        let rec = p
            .protect(
                obs_on(
                    &env,
                    src,
                    &format!("dcy{i}"),
                    &format!("prod{i}"),
                    &long_name,
                    &format!("pw{i}"),
                ),
                &env,
            )
            .expect("protect");
        store.ingest(&rec).expect("ingest");
        if i % 500 == 0 {
            tick(&env, 30);
        }
    }
    let s = store.stats();
    assert!(s.buckets <= 10, "{s:?}");
    assert!(s.aggregates <= 200, "{s:?}");
    assert!(s.overflowed > 0, "{s:?}");
    assert!(s.evicted_buckets > 0, "{s:?}");
    let latest = store.buckets().last().copied().expect("bucket");
    let view = store
        .query(
            &Dimension::All,
            latest,
            Timestamp::from_unix_millis(u64::MAX),
            100,
        )
        .expect("view");
    assert!(view.top_usernames.len() <= 8);
    assert!(view.top_secrets.len() <= 8);
    assert!(view.top_usernames.iter().all(|e| e.value.len() <= 16));
    let other = store.query(
        &Dimension::Other("decoy".into()),
        latest,
        Timestamp::from_unix_millis(u64::MAX),
        5,
    );
    assert!(other.is_some_and(|o| o.attempts > 0));
}

#[test]
fn late_records_do_not_evict_newer_buckets() {
    let env = test_env();
    let limits = StoreLimits {
        bucket_secs: 60,
        max_buckets: 2,
        ..StoreLimits::default()
    };
    let store = InMemoryCredStore::new(limits);
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let p = Protector::new(keys, ShapeConfig::default(), IntakeLimits::default());
    let early = p.protect(obs(&env, ip(1), "a", "b"), &env).expect("early");
    tick(&env, 120);
    let mid = p.protect(obs(&env, ip(1), "a", "b"), &env).expect("mid");
    tick(&env, 120);
    let late = p.protect(obs(&env, ip(1), "a", "b"), &env).expect("late");
    store.ingest(&mid).expect("mid");
    store.ingest(&late).expect("late");
    store.ingest(&early).expect("early");
    assert_eq!(store.buckets().len(), 2);
    assert_eq!(store.stats().dropped_late, 1);
    assert_eq!(store.stats().evicted_buckets, 0);
}
