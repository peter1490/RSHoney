//! Port contracts, exercised on the in-memory doubles through `Arc<dyn Trait>`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::TestEnv;
use rsh_core::Sha256Digest;
use rsh_core::ports::memory::*;
use rsh_core::ports::*;

#[tokio::test]
async fn event_sink_collects_and_bounds() {
    let sink = Arc::new(MemoryEventSink::new(2));
    let dynsink: Arc<dyn EventSink> = sink.clone();
    let events = common::sample_events();
    dynsink.publish(&events[0]).await.unwrap();
    dynsink.publish(&events[1]).await.unwrap();
    assert!(matches!(
        dynsink.publish(&events[2]).await,
        Err(PortError::LimitExceeded { .. })
    ));
    assert_eq!(sink.events(), events[..2].to_vec());
    assert_eq!(sink.take().len(), 2);
    assert!(sink.is_empty());
    sink.set_unavailable(true);
    assert!(matches!(
        dynsink.publish(&events[0]).await,
        Err(PortError::Unavailable(_))
    ));
}

#[tokio::test]
async fn object_store_is_content_addressed_and_verified() {
    let store = Arc::new(MemoryObjectStore::new(ObjectStoreLimits {
        max_object_bytes: 16,
        max_total_bytes: 24,
    }));
    let dynstore: Arc<dyn ObjectStore> = store.clone();
    let a = dynstore.put(Bytes::from_static(b"abc")).await.unwrap();
    assert_eq!(a.sha256, Sha256Digest::of(b"abc"));
    assert_eq!(a.size, 3);
    // Idempotent: same bytes, same address, no double counting.
    assert_eq!(dynstore.put(Bytes::from_static(b"abc")).await.unwrap(), a);
    assert_eq!(store.total_bytes(), 3);
    assert!(dynstore.exists(&a.sha256).await.unwrap());
    assert_eq!(
        dynstore.get(&a.sha256).await.unwrap().as_deref(),
        Some(&b"abc"[..])
    );
    let missing = Sha256Digest::of(b"nope");
    assert_eq!(dynstore.get(&missing).await.unwrap(), None);
    assert!(!dynstore.exists(&missing).await.unwrap());
    assert!(matches!(
        dynstore.put(Bytes::from(vec![0u8; 17])).await,
        Err(PortError::LimitExceeded {
            what: "object size",
            ..
        })
    ));
    dynstore.put(Bytes::from(vec![1u8; 16])).await.unwrap();
    assert!(matches!(
        dynstore.put(Bytes::from(vec![2u8; 16])).await,
        Err(PortError::LimitExceeded {
            what: "total bytes",
            ..
        })
    ));
    store.corrupt(&a.sha256, Bytes::from_static(b"abd"));
    assert!(matches!(
        dynstore.get(&a.sha256).await,
        Err(PortError::Integrity(_))
    ));
}

#[tokio::test]
async fn actor_state_namespaces_and_expiry() {
    let env = Arc::new(TestEnv::default());
    let store: Arc<dyn ActorStateStore> = Arc::new(MemoryActorStateStore::new(
        env.clone(),
        ActorStateLimits {
            max_entries: 3,
            ..ActorStateLimits::default()
        },
    ));
    store
        .put(
            "act_a/vfs",
            "/tmp/x",
            Bytes::from_static(b"1"),
            Some(Duration::from_secs(60)),
        )
        .await
        .unwrap();
    store
        .put("act_a/vfs", "/tmp/y", Bytes::from_static(b"2"), None)
        .await
        .unwrap();
    store
        .put("act_b/vfs", "/tmp/x", Bytes::from_static(b"3"), None)
        .await
        .unwrap();
    assert_eq!(
        store.get("act_a/vfs", "/tmp/x").await.unwrap().as_deref(),
        Some(&b"1"[..])
    );
    assert_eq!(
        store.get("act_b/vfs", "/tmp/x").await.unwrap().as_deref(),
        Some(&b"3"[..])
    );
    assert_eq!(
        store.keys("act_a/vfs", 10).await.unwrap(),
        ["/tmp/x", "/tmp/y"]
    );
    assert_eq!(store.keys("act_a/vfs", 1).await.unwrap(), ["/tmp/x"]);
    // Full: a fourth key is refused...
    assert!(matches!(
        store.put("act_c", "k", Bytes::new(), None).await,
        Err(PortError::LimitExceeded { .. })
    ));
    // ...until the TTL frees a slot.
    env.advance(Duration::from_secs(61));
    assert_eq!(store.get("act_a/vfs", "/tmp/x").await.unwrap(), None);
    assert_eq!(store.keys("act_a/vfs", 10).await.unwrap(), ["/tmp/y"]);
    store.put("act_c", "k", Bytes::new(), None).await.unwrap();
    assert!(store.delete("act_c", "k").await.unwrap());
    assert!(!store.delete("act_c", "k").await.unwrap());
    assert!(matches!(
        store.get("", "k").await,
        Err(PortError::Invalid(_))
    ));
    assert!(matches!(
        store.put("ns", &"k".repeat(2000), Bytes::new(), None).await,
        Err(PortError::Invalid(_))
    ));
}

#[tokio::test]
async fn secret_box_round_trip_and_binding() {
    let env = Arc::new(TestEnv::default());
    let sb: Arc<dyn SecretBox> = Arc::new(MemorySecretBox::new([1; 32], "k1", env.clone()));
    let sealed = sb.seal("ctx-a", b"hunter2").await.unwrap();
    assert_eq!(sealed.key_id, "k1");
    assert!(!sealed.ciphertext.contains(&hex::encode(b"hunter2")));
    assert_eq!(sb.open("ctx-a", &sealed).await.unwrap(), b"hunter2");
    // Context is bound.
    assert!(matches!(
        sb.open("ctx-b", &sealed).await,
        Err(PortError::Integrity(_))
    ));
    // Tampering is detected.
    let mut t = sealed.clone();
    let mut ct = hex::decode(&t.ciphertext).unwrap();
    ct[0] ^= 1;
    t.ciphertext = hex::encode(ct);
    assert!(matches!(
        sb.open("ctx-a", &t).await,
        Err(PortError::Integrity(_))
    ));
    // Nonces differ, so equal plaintexts give different ciphertexts.
    let again = sb.seal("ctx-a", b"hunter2").await.unwrap();
    assert_ne!(again.ciphertext, sealed.ciphertext);
    // Malformed input never panics.
    let mut bad = sealed.clone();
    bad.ciphertext = "00".into();
    assert!(sb.open("ctx-a", &bad).await.is_err());
    bad.ciphertext = "zz".repeat(40);
    assert!(sb.open("ctx-a", &bad).await.is_err());
    bad.nonce = "00".into();
    assert!(sb.open("ctx-a", &bad).await.is_err());
    // Keyed hash: deterministic per key and context.
    let h1 = sb.keyed_hash("c", b"x").await.unwrap();
    assert_eq!(h1, sb.keyed_hash("c", b"x").await.unwrap());
    assert_ne!(h1, sb.keyed_hash("d", b"x").await.unwrap());
    let other: Arc<dyn SecretBox> = Arc::new(MemorySecretBox::new([2; 32], "k1", env));
    assert_ne!(h1, other.keyed_hash("c", b"x").await.unwrap());
    // Size limit.
    assert!(matches!(
        sb.seal("c", &vec![0u8; MemorySecretBox::DEFAULT_MAX_PLAINTEXT + 1])
            .await,
        Err(PortError::LimitExceeded { .. })
    ));
}
