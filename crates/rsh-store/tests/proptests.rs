//! Property tests: arbitrary bytes and strings into every public parser and every in-memory
//! store entry point. The assertion is "no panic, and an error rather than a wrong answer".

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use proptest::prelude::*;
use rsh_base::{Env, TestEnv};
use rsh_core::Sha256Digest;
use rsh_core::ports::ActorStateStore;
use rsh_store::actor_state::{CasActorStateStore, MemoryCasActorStateStore};
use rsh_store::config::{QueryLimits, StoreConfig};
use rsh_store::events::{
    AggregateQuery, Cursor, EventBatch, EventStore, Filter, MemoryEventStore, PreparedEvent,
    RollupQuery, SearchQuery, TailCursor, TimeRange,
};
use rsh_store::objects::{MemoryObjects, ObjectStoreExt, PutOptions, digest_from_key, object_key};
use rsh_store::state::model::Setting;
use rsh_store::state::{AuditInput, Cond, ListQuery, MemoryStateStore, SqlValue, StateStoreExt};

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..max)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn query_documents_from_arbitrary_bytes(b in bytes(1024)) {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store = MemoryEventStore::new(env, QueryLimits::default(), 1_000);
        rt().block_on(async {
            if let Ok(q) = serde_json::from_slice::<SearchQuery>(&b) {
                let _ = store.search(&q).await;
            }
            if let Ok(q) = serde_json::from_slice::<AggregateQuery>(&b) {
                let _ = store.aggregate(&q).await;
            }
            if let Ok(q) = serde_json::from_slice::<RollupQuery>(&b) {
                let _ = store.rollup(&q).await;
            }
        });
        let _ = serde_json::from_slice::<StoreConfig>(&b).map(|c| c.validate());
    }

    #[test]
    fn cursor_tokens(s in any::<String>(), b in bytes(256)) {
        let lossy = String::from_utf8_lossy(&b).into_owned();
        for t in [s.as_str(), lossy.as_str()] {
            if let Ok(c) = Cursor::from_token(t) {
                // A token that parses round-trips.
                prop_assert_eq!(Cursor::from_token(&c.to_token()).ok(), Some(c));
            }
            let _ = serde_json::from_value::<TailCursor>(serde_json::Value::String(t.to_owned()));
        }
    }

    #[test]
    fn events_from_arbitrary_json(b in bytes(2048)) {
        if let Ok(e) = rsh_core::Event::from_json_slice(&b, &rsh_core::event::EventLimits::default()) {
            let _ = PreparedEvent::prepare(&e, 1 << 20);
            let (batch, _) = EventBatch::from_events(&[e], 1 << 20);
            let env: Arc<dyn Env> = Arc::new(TestEnv::default());
            let store = MemoryEventStore::new(env, QueryLimits::default(), 1_000);
            let _ = rt().block_on(store.insert(&batch));
        }
    }

    #[test]
    fn hostile_strings_in_filters(s in any::<String>()) {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store = MemoryEventStore::new(env, QueryLimits::default(), 1_000);
        let range = TimeRange::new(
            rsh_core::Timestamp::from_unix_seconds(1_767_000_000).unwrap(),
            rsh_core::Timestamp::from_unix_seconds(1_767_086_400).unwrap(),
        );
        let filters = vec![
            Filter::eq("user_name", s.as_str()),
            Filter::eq("source_ip", s.as_str()),
            Filter::eq("source_port", s.as_str()),
            Filter::eq("timestamp", s.as_str()),
            Filter::Contains { column: "url_original".into(), value: s.clone(), case_insensitive: true },
            Filter::Prefix { column: "url_path".into(), value: s.clone() },
            Filter::Cidr { column: "source_ip".into(), value: s.clone() },
            Filter::Has { column: "related_user".into(), value: s.clone() },
            Filter::text(s.clone()),
            Filter::eq(&s, "x"),
        ];
        rt().block_on(async {
            for f in filters {
                let _ = store.search(&SearchQuery::new(range, f, 10)).await;
            }
        });
    }

    #[test]
    fn object_keys(prefix in any::<String>(), key in any::<String>()) {
        let _ = digest_from_key(&prefix, &key);
        let d = Sha256Digest::of(key.as_bytes());
        prop_assert_eq!(digest_from_key(&prefix, &object_key(&prefix, &d)), Some(d));
    }

    #[test]
    fn objects_round_trip_and_claims(data in bytes(4096), claim in any::<[u8; 32]>()) {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store = MemoryObjects::new(env);
        rt().block_on(async {
            let claimed = Sha256Digest(claim);
            let r = store.put_with(Bytes::from(data.clone()), PutOptions { expected: Some(claimed), ..PutOptions::default() }).await;
            prop_assert_eq!(r.is_ok(), claimed == Sha256Digest::of(&data));
            let s = rsh_core::ports::ObjectStore::put(&store, Bytes::from(data.clone())).await.unwrap();
            let back = rsh_core::ports::ObjectStore::get(&store, &s.sha256).await.unwrap();
            prop_assert_eq!(back.as_deref(), Some(&data[..]));
            Ok(())
        })?;
    }

    #[test]
    fn actor_state_arbitrary_keys(ns in any::<String>(), key in any::<String>(), value in bytes(512)) {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store = MemoryCasActorStateStore::new(env);
        rt().block_on(async {
            match store.put(&ns, &key, Bytes::from(value.clone()), Some(Duration::from_secs(5))).await {
                Ok(()) => {
                    let got = store.get(&ns, &key).await.unwrap();
                    prop_assert_eq!(got.as_deref(), Some(&value[..]));
                    let e = store.get_entry(&ns, &key).await.unwrap().unwrap();
                    let o = store.compare_and_set(&ns, &key, Some(e.revision), Bytes::new(), None).await.unwrap();
                    prop_assert!(o.is_applied());
                }
                Err(_) => prop_assert!(ns.is_empty() || ns.contains('\0') || key.contains('\0') || ns.len() > 256 || key.len() > 1024),
            }
            Ok(())
        })?;
    }

    #[test]
    fn state_conditions_and_audit(s in any::<String>(), n in any::<i64>(), details in any::<String>()) {
        let env: Arc<dyn Env> = Arc::new(TestEnv::default());
        let store = MemoryStateStore::new(env);
        rt().block_on(async {
            for c in [
                Cond::Eq("key".into(), SqlValue::Text(s.clone())),
                Cond::Lt("key".into(), SqlValue::BigInt(n)),
                Cond::Eq(s.clone(), SqlValue::Text("x".into())),
                Cond::Contains("key".into(), s.clone()),
                Cond::In("key".into(), vec![SqlValue::Text(s.clone()); 3]),
            ] {
                let _ = store.list::<Setting>(&ListQuery::new(10).when(c)).await;
            }
            let input = AuditInput::new(s.clone(), s.clone(), s.clone())
                .with_details(serde_json::json!({ "d": details, "n": n }));
            let _ = store.append_audit(&s, input).await;
            let v = store.verify_audit().await.unwrap();
            prop_assert!(v.broken.is_none());
            Ok(())
        })?;
    }
}
