//! Delivery semantics every backend must share. Each case uses its own namespace so cases
//! can run one after another against a single server.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use rsh_bus::{
    BusError, BusMetrics, ConsumerSource, ConsumerSpec, KvBucketSpec, KvEvent, KvSource,
    OutboundMessage, Provisioner, Publisher, StartTimeSpec, StorageKind, StreamSpec, Topology,
    header,
};

/// Everything the suite needs from a backend.
pub struct Harness {
    pub name: &'static str,
    pub provisioner: Arc<dyn Provisioner>,
    pub publisher: Arc<dyn Publisher>,
    pub consumers: Arc<dyn ConsumerSource>,
    pub kv: Arc<dyn KvSource>,
    pub metrics: Arc<BusMetrics>,
}

pub fn stream(name: &str, subjects: &[&str]) -> StreamSpec {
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

pub fn consumer(stream: &str, name: &str) -> ConsumerSpec {
    ConsumerSpec {
        stream: stream.into(),
        name: name.into(),
        filter_subjects: vec![],
        ack_wait_ms: 30_000,
        max_deliveries: 5,
        dead_letter_subject: None,
        max_ack_pending: 1_000,
    }
}

fn msg(subject: &str, i: u32) -> OutboundMessage {
    OutboundMessage::new(subject.to_owned(), Bytes::from(format!("payload-{i}")))
        .content_type("application/json")
        .schema_version("1")
        .producer_id("farm-1")
        .idempotency_key(format!("{subject}-{i}"))
}

const WAIT: Duration = Duration::from_secs(3);
const SHORT: Duration = Duration::from_millis(300);

async fn publish_fetch_ack_in_order(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    h.provisioner
        .provision(&Topology {
            streams: vec![stream(&s, &[&format!("{ns}.ev.>")])],
            consumers: vec![consumer(&s, "c1")],
            ..Default::default()
        })
        .await
        .expect("provision");
    let mut seqs = Vec::new();
    for i in 0..5 {
        let ack = h
            .publisher
            .publish(msg(&format!("{ns}.ev.http"), i))
            .await
            .expect("publish");
        assert_eq!(ack.stream, s);
        assert!(!ack.duplicate);
        seqs.push(ack.sequence);
    }
    assert!(seqs.windows(2).all(|w| w[0] < w[1]), "sequences increase");
    let c = h.consumers.bind_consumer(&s, "c1").await.expect("bind");
    assert_eq!(c.name(), "c1");
    assert_eq!(c.stream(), s);
    let got = c.fetch(10, WAIT).await.expect("fetch");
    assert_eq!(got.len(), 5, "{}: all five delivered", h.name);
    for (i, d) in got.iter().enumerate() {
        assert_eq!(d.payload, Bytes::from(format!("payload-{i}")));
        assert_eq!(d.subject, format!("{ns}.ev.http"));
        assert_eq!(d.delivery_count, 1);
        assert_eq!(d.stream_sequence, seqs[i]);
        assert_eq!(
            d.headers.get(header::CONTENT_TYPE),
            Some("application/json")
        );
        assert_eq!(d.headers.get(header::SCHEMA_VERSION), Some("1"));
        assert_eq!(d.headers.get(header::PRODUCER_ID), Some("farm-1"));
        assert_eq!(
            d.headers.get(header::IDEMPOTENCY_KEY).map(str::to_owned),
            Some(format!("{ns}.ev.http-{i}"))
        );
    }
    for d in got {
        d.ack().await.expect("ack");
    }
    let again = c.fetch(10, SHORT).await.expect("fetch");
    assert!(
        again.is_empty(),
        "{}: acked messages are not redelivered",
        h.name
    );
}

async fn batch_bounds_and_binary_payload(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    h.provisioner
        .provision(&Topology {
            streams: vec![stream(&s, &[&format!("{ns}.ev.>")])],
            consumers: vec![consumer(&s, "c1")],
            ..Default::default()
        })
        .await
        .expect("provision");
    let binary: Vec<u8> = (0..=255u8).collect();
    h.publisher
        .publish(
            OutboundMessage::new(format!("{ns}.ev.bin"), binary.clone()).header("X-Multi", "a"),
        )
        .await
        .expect("publish");
    for i in 0..9 {
        h.publisher
            .publish(msg(&format!("{ns}.ev.x"), i))
            .await
            .expect("publish");
    }
    let c = h.consumers.bind_consumer(&s, "c1").await.expect("bind");
    let first = c.fetch(3, WAIT).await.expect("fetch");
    assert_eq!(first.len(), 3, "{}: batch is bounded", h.name);
    assert_eq!(first[0].payload.as_ref(), binary.as_slice());
    assert_eq!(first[0].headers.get("X-Multi"), Some("a"));
    let mut total = first.len();
    for d in first {
        d.ack().await.expect("ack");
    }
    while total < 10 {
        let more = c.fetch(10, WAIT).await.expect("fetch");
        assert!(!more.is_empty());
        total += more.len();
        for d in more {
            d.ack().await.expect("ack");
        }
    }
    assert_eq!(total, 10);
}

async fn deduplication(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    h.provisioner
        .provision(&Topology {
            streams: vec![stream(&s, &[&format!("{ns}.ev.>")])],
            consumers: vec![consumer(&s, "c1")],
            ..Default::default()
        })
        .await
        .expect("provision");
    let m = msg(&format!("{ns}.ev.x"), 1);
    let a1 = h.publisher.publish(m.clone()).await.expect("publish");
    let a2 = h.publisher.publish(m).await.expect("publish");
    assert!(!a1.duplicate);
    assert!(
        a2.duplicate,
        "{}: same idempotency key is a duplicate",
        h.name
    );
    assert_eq!(a1.sequence, a2.sequence);
    let c = h.consumers.bind_consumer(&s, "c1").await.expect("bind");
    let got = c.fetch(10, WAIT).await.expect("fetch");
    assert_eq!(got.len(), 1);
    for d in got {
        d.ack().await.expect("ack");
    }
    assert!(c.fetch(10, SHORT).await.expect("fetch").is_empty());
}

async fn errors(h: &Harness, ns: &str) {
    let r = h
        .publisher
        .publish(OutboundMessage::new(format!("{ns}.nowhere"), "x"))
        .await;
    assert!(matches!(r, Err(BusError::NoStream(_))), "{}: {r:?}", h.name);
    let r = h
        .publisher
        .publish(OutboundMessage::new(format!("{ns}.bad subject"), "x"))
        .await;
    assert!(
        matches!(r, Err(BusError::InvalidSubject(_))),
        "{}: {r:?}",
        h.name
    );
    let r = h
        .publisher
        .publish(OutboundMessage::new(format!("{ns}.x"), "x").header("Nats-Rollup", "all"))
        .await;
    assert!(
        matches!(r, Err(BusError::InvalidHeader(_))),
        "{}: {r:?}",
        h.name
    );
    let r = h.consumers.bind_consumer(&format!("{ns}_NONE"), "c").await;
    assert!(
        matches!(
            r,
            Err(BusError::StreamNotFound(_)) | Err(BusError::ConsumerNotFound(_))
        ),
        "{}: {:?}",
        h.name,
        r.err()
    );
}

async fn nak_with_delay(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    h.provisioner
        .provision(&Topology {
            streams: vec![stream(&s, &[&format!("{ns}.ev.>")])],
            consumers: vec![consumer(&s, "c1")],
            ..Default::default()
        })
        .await
        .expect("provision");
    h.publisher
        .publish(msg(&format!("{ns}.ev.x"), 1))
        .await
        .expect("publish");
    let c = h.consumers.bind_consumer(&s, "c1").await.expect("bind");
    let mut got = c.fetch(1, WAIT).await.expect("fetch");
    let d = got.pop().expect("one");
    let naked_at = Instant::now();
    d.nak(Duration::from_millis(700)).await.expect("nak");
    let early = c.fetch(1, Duration::from_millis(200)).await.expect("fetch");
    assert!(
        early.is_empty(),
        "{}: not redelivered before the delay",
        h.name
    );
    let mut again = c.fetch(1, WAIT).await.expect("fetch");
    let d = again.pop().expect("redelivered");
    assert!(
        naked_at.elapsed() >= Duration::from_millis(600),
        "{}: delay honoured",
        h.name
    );
    assert_eq!(d.delivery_count, 2);
    d.ack().await.expect("ack");
    assert!(h.metrics.snapshot().redeliveries >= 1);
}

async fn ack_wait_redelivery_and_in_progress(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    let mut c1 = consumer(&s, "c1");
    c1.ack_wait_ms = 1_000;
    h.provisioner
        .provision(&Topology {
            streams: vec![stream(&s, &[&format!("{ns}.ev.>")])],
            consumers: vec![c1],
            ..Default::default()
        })
        .await
        .expect("provision");
    h.publisher
        .publish(msg(&format!("{ns}.ev.x"), 1))
        .await
        .expect("publish");
    let c = h.consumers.bind_consumer(&s, "c1").await.expect("bind");
    let first = c.fetch(1, WAIT).await.expect("fetch");
    assert_eq!(first.len(), 1);
    // Keep it alive past the ack wait with progress signals.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        first[0].in_progress().await.expect("progress");
    }
    let none = c.fetch(1, Duration::from_millis(300)).await.expect("fetch");
    assert!(
        none.is_empty(),
        "{}: in-progress prevents redelivery",
        h.name
    );
    // Now abandon it.
    drop(first);
    let mut again = c.fetch(1, Duration::from_secs(4)).await.expect("fetch");
    let d = again.pop().expect("redelivered after ack wait");
    assert_eq!(d.delivery_count, 2);
    d.ack().await.expect("ack");
}

async fn max_deliveries_dead_letters(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    let dlq = format!("{ns}_DLQ");
    let mut c1 = consumer(&s, "c1");
    c1.max_deliveries = 2;
    c1.dead_letter_subject = Some(format!("{ns}.dlq.c1"));
    h.provisioner
        .provision(&Topology {
            streams: vec![
                stream(&s, &[&format!("{ns}.ev.>")]),
                stream(&dlq, &[&format!("{ns}.dlq.>")]),
            ],
            consumers: vec![c1, consumer(&dlq, "quarantine")],
            ..Default::default()
        })
        .await
        .expect("provision");
    let before = h.metrics.snapshot().dead_lettered;
    let ack = h
        .publisher
        .publish(msg(&format!("{ns}.ev.x"), 7))
        .await
        .expect("publish");
    let c = h.consumers.bind_consumer(&s, "c1").await.expect("bind");
    let d = c.fetch(1, WAIT).await.expect("fetch").pop().expect("1st");
    assert_eq!(d.delivery_count, 1);
    d.nak(Duration::ZERO).await.expect("nak");
    let d = c.fetch(1, WAIT).await.expect("fetch").pop().expect("2nd");
    assert_eq!(d.delivery_count, 2);
    d.nak(Duration::ZERO)
        .await
        .expect("nak at limit dead-letters");
    assert!(
        c.fetch(1, Duration::from_millis(500))
            .await
            .expect("fetch")
            .is_empty()
    );
    let q = h
        .consumers
        .bind_consumer(&dlq, "quarantine")
        .await
        .expect("bind");
    let d = q
        .fetch(1, WAIT)
        .await
        .expect("fetch")
        .pop()
        .expect("dead-lettered");
    assert_eq!(d.payload, Bytes::from("payload-7"));
    assert_eq!(d.subject, format!("{ns}.dlq.c1"));
    assert_eq!(d.headers.get(header::DLQ_REASON), Some("max-deliveries"));
    let orig_subject = format!("{ns}.ev.x");
    assert_eq!(
        d.headers.get(header::DLQ_ORIGINAL_SUBJECT),
        Some(orig_subject.as_str())
    );
    assert_eq!(d.headers.get(header::DLQ_STREAM), Some(s.as_str()));
    assert_eq!(d.headers.get(header::DLQ_CONSUMER), Some("c1"));
    assert_eq!(d.headers.get(header::DLQ_DELIVERIES), Some("2"));
    let seq = ack.sequence.to_string();
    assert_eq!(d.headers.get(header::DLQ_SEQUENCE), Some(seq.as_str()));
    let orig_key = format!("{ns}.ev.x-7");
    assert_eq!(
        d.headers.get(header::DLQ_ORIGINAL_ID),
        Some(orig_key.as_str())
    );
    assert_eq!(
        d.headers.get(header::CONTENT_TYPE),
        Some("application/json")
    );
    d.ack().await.expect("ack");
    assert_eq!(h.metrics.snapshot().dead_lettered, before + 1);
}

async fn ack_wait_expiry_dead_letters_on_fetch(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    let dlq = format!("{ns}_DLQ");
    let mut c1 = consumer(&s, "c1");
    c1.max_deliveries = 1;
    c1.ack_wait_ms = 500;
    c1.dead_letter_subject = Some(format!("{ns}.dlq.c1"));
    h.provisioner
        .provision(&Topology {
            streams: vec![
                stream(&s, &[&format!("{ns}.ev.>")]),
                stream(&dlq, &[&format!("{ns}.dlq.>")]),
            ],
            consumers: vec![c1, consumer(&dlq, "quarantine")],
            ..Default::default()
        })
        .await
        .expect("provision");
    h.publisher
        .publish(msg(&format!("{ns}.ev.x"), 1))
        .await
        .expect("publish");
    let c = h.consumers.bind_consumer(&s, "c1").await.expect("bind");
    let d = c.fetch(1, WAIT).await.expect("fetch");
    assert_eq!(d.len(), 1);
    drop(d); // never settled
    let again = c.fetch(1, Duration::from_secs(2)).await.expect("fetch");
    assert!(
        again.is_empty(),
        "{}: over-limit message is not handed out",
        h.name
    );
    let q = h
        .consumers
        .bind_consumer(&dlq, "quarantine")
        .await
        .expect("bind");
    let d = q
        .fetch(1, WAIT)
        .await
        .expect("fetch")
        .pop()
        .expect("dead-lettered");
    assert_eq!(d.headers.get(header::DLQ_REASON), Some("max-deliveries"));
    d.ack().await.expect("ack");
}

async fn explicit_dead_letter(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    let dlq = format!("{ns}_DLQ");
    let mut c1 = consumer(&s, "c1");
    c1.dead_letter_subject = Some(format!("{ns}.dlq.c1"));
    h.provisioner
        .provision(&Topology {
            streams: vec![
                stream(&s, &[&format!("{ns}.ev.>")]),
                stream(&dlq, &[&format!("{ns}.dlq.>")]),
            ],
            consumers: vec![c1, consumer(&dlq, "quarantine")],
            ..Default::default()
        })
        .await
        .expect("provision");
    h.publisher
        .publish(msg(&format!("{ns}.ev.x"), 1))
        .await
        .expect("publish");
    let c = h.consumers.bind_consumer(&s, "c1").await.expect("bind");
    let d = c.fetch(1, WAIT).await.expect("fetch").pop().expect("one");
    d.dead_letter("schema: missing field \"ts\"\r\ninjected: header")
        .await
        .expect("dead-letter");
    assert!(
        c.fetch(1, Duration::from_millis(500))
            .await
            .expect("fetch")
            .is_empty()
    );
    let q = h
        .consumers
        .bind_consumer(&dlq, "quarantine")
        .await
        .expect("bind");
    let d = q
        .fetch(1, WAIT)
        .await
        .expect("fetch")
        .pop()
        .expect("dead-lettered");
    assert_eq!(d.headers.get(header::DLQ_REASON), Some("rejected"));
    assert_eq!(
        d.headers.get(header::DLQ_DETAIL),
        Some("schema: missing field \"ts\"??injected: header")
    );
    assert_eq!(d.headers.get(header::DLQ_DELIVERIES), Some("1"));
    d.ack().await.expect("ack");
}

async fn durable_resume_and_independent_consumers(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    h.provisioner
        .provision(&Topology {
            streams: vec![stream(&s, &[&format!("{ns}.ev.>")])],
            consumers: vec![consumer(&s, "a"), consumer(&s, "b")],
            ..Default::default()
        })
        .await
        .expect("provision");
    for i in 0..4 {
        h.publisher
            .publish(msg(&format!("{ns}.ev.x"), i))
            .await
            .expect("publish");
    }
    let a = h.consumers.bind_consumer(&s, "a").await.expect("bind");
    let got = a.fetch(2, WAIT).await.expect("fetch");
    assert_eq!(got.len(), 2);
    for d in got {
        d.ack().await.expect("ack");
    }
    drop(a);
    let a2 = h.consumers.bind_consumer(&s, "a").await.expect("rebind");
    let rest = a2.fetch(10, WAIT).await.expect("fetch");
    let payloads: Vec<_> = rest.iter().map(|d| d.payload.clone()).collect();
    assert_eq!(
        payloads,
        vec![Bytes::from("payload-2"), Bytes::from("payload-3")],
        "{}: durable consumer resumes",
        h.name
    );
    for d in rest {
        d.ack().await.expect("ack");
    }
    let b = h.consumers.bind_consumer(&s, "b").await.expect("bind");
    let mut all = Vec::new();
    while all.len() < 4 {
        let got = b.fetch(10, WAIT).await.expect("fetch");
        assert!(!got.is_empty());
        all.extend(got);
    }
    assert_eq!(all.len(), 4, "{}: consumers are independent", h.name);
    for d in all {
        d.ack().await.expect("ack");
    }
}

async fn filter_subjects(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    let mut f = consumer(&s, "http");
    f.filter_subjects = vec![format!("{ns}.ev.http.>")];
    h.provisioner
        .provision(&Topology {
            streams: vec![stream(&s, &[&format!("{ns}.ev.>")])],
            consumers: vec![f],
            ..Default::default()
        })
        .await
        .expect("provision");
    h.publisher
        .publish(msg(&format!("{ns}.ev.ssh.auth"), 1))
        .await
        .expect("publish");
    h.publisher
        .publish(msg(&format!("{ns}.ev.http.req"), 2))
        .await
        .expect("publish");
    let c = h.consumers.bind_consumer(&s, "http").await.expect("bind");
    let got = c.fetch(10, WAIT).await.expect("fetch");
    assert_eq!(got.len(), 1, "{}: filter applies", h.name);
    assert_eq!(got[0].subject, format!("{ns}.ev.http.req"));
    for d in got {
        d.ack().await.expect("ack");
    }
}

async fn key_value(h: &Harness, ns: &str) {
    let bucket = format!("{ns}_ACTORS");
    let plain = format!("{ns}_PLAIN");
    h.provisioner
        .provision(&Topology {
            kv_buckets: vec![
                KvBucketSpec {
                    bucket: bucket.clone(),
                    max_age_secs: 0,
                    per_key_ttl: true,
                    max_bytes: 0,
                    max_value_bytes: 1024,
                    replicas: 1,
                    storage: StorageKind::Memory,
                },
                KvBucketSpec {
                    bucket: plain.clone(),
                    max_age_secs: 0,
                    per_key_ttl: false,
                    max_bytes: 0,
                    max_value_bytes: 0,
                    replicas: 1,
                    storage: StorageKind::Memory,
                },
            ],
            ..Default::default()
        })
        .await
        .expect("provision");
    let kv = h.kv.open_kv(&bucket).await.expect("open");
    let mut watch = kv.watch("actor.*").await.expect("watch");

    assert_eq!(kv.get("actor.1").await.expect("get"), None);
    let r1 = kv
        .put("actor.1", Bytes::from("v1"), None)
        .await
        .expect("put");
    let e = kv.get("actor.1").await.expect("get").expect("present");
    assert_eq!(e.value, Bytes::from("v1"));
    assert_eq!(e.revision, r1);
    // Compare-and-set.
    let conflict = kv
        .compare_and_set("actor.1", Bytes::from("x"), None, None)
        .await;
    assert!(
        matches!(conflict, Err(BusError::KvConflict(_))),
        "{}: {conflict:?}",
        h.name
    );
    let r2 = kv
        .compare_and_set("actor.1", Bytes::from("v2"), Some(r1), None)
        .await
        .expect("cas");
    assert!(r2 > r1);
    let stale = kv
        .compare_and_set("actor.1", Bytes::from("v3"), Some(r1), None)
        .await;
    assert!(
        matches!(stale, Err(BusError::KvConflict(_))),
        "{}: {stale:?}",
        h.name
    );
    let created = kv
        .compare_and_set("actor.2", Bytes::from("new"), None, None)
        .await
        .expect("create");
    assert!(created > r2);
    // Delete, then create again.
    kv.delete("actor.1").await.expect("delete");
    assert_eq!(kv.get("actor.1").await.expect("get"), None);
    kv.compare_and_set("actor.1", Bytes::from("again"), None, None)
        .await
        .expect("create after delete");
    // Limits and validation.
    let big = kv
        .put("actor.big", Bytes::from(vec![0u8; 2048]), None)
        .await;
    assert!(
        matches!(big, Err(BusError::TooLarge { .. })),
        "{}: {big:?}",
        h.name
    );
    let bad = kv.put("actor..x", Bytes::from("v"), None).await;
    assert!(
        matches!(bad, Err(BusError::InvalidKey(_))),
        "{}: {bad:?}",
        h.name
    );
    // Watch saw the changes in order.
    let mut seen = Vec::new();
    while seen.len() < 5 {
        let ev = tokio::time::timeout(WAIT, watch.next())
            .await
            .expect("watch event in time")
            .expect("stream open")
            .expect("event");
        seen.push(ev);
    }
    assert!(matches!(&seen[0], KvEvent::Put(e) if e.key == "actor.1" && e.value == "v1"));
    assert!(matches!(&seen[1], KvEvent::Put(e) if e.value == "v2"));
    assert!(matches!(&seen[2], KvEvent::Put(e) if e.key == "actor.2"));
    assert!(matches!(&seen[3], KvEvent::Delete { key, .. } if key == "actor.1"));
    assert!(matches!(&seen[4], KvEvent::Put(e) if e.value == "again"));
    // Per-key TTL.
    kv.put(
        "ttl.k",
        Bytes::from("short"),
        Some(Duration::from_millis(1)),
    )
    .await
    .expect("put ttl");
    assert!(kv.get("ttl.k").await.expect("get").is_some());
    tokio::time::sleep(Duration::from_millis(2_600)).await;
    assert_eq!(
        kv.get("ttl.k").await.expect("get"),
        None,
        "{}: TTL expired",
        h.name
    );
    // TTL refused where not enabled.
    let p = h.kv.open_kv(&plain).await.expect("open");
    let r = p
        .put("k", Bytes::from("v"), Some(Duration::from_secs(5)))
        .await;
    assert!(
        matches!(r, Err(BusError::TtlNotEnabled(_))),
        "{}: {r:?}",
        h.name
    );
    let r = h.kv.open_kv(&format!("{ns}_NOPE")).await;
    assert!(
        matches!(r, Err(BusError::BucketNotFound(_))),
        "{}: {:?}",
        h.name,
        r.err()
    );
}

async fn key_listing(h: &Harness, ns: &str) {
    let bucket = format!("{ns}_KEYS");
    h.provisioner
        .provision(&Topology {
            kv_buckets: vec![KvBucketSpec {
                bucket: bucket.clone(),
                max_age_secs: 0,
                per_key_ttl: true,
                max_bytes: 0,
                max_value_bytes: 0,
                replicas: 1,
                storage: StorageKind::Memory,
            }],
            ..Default::default()
        })
        .await
        .expect("provision");
    let kv = h.kv.open_kv(&bucket).await.expect("open");
    let list = async |prefix: &str, limit: usize| {
        let mut l = tokio::time::timeout(WAIT, kv.keys(prefix, limit))
            .await
            .expect("listing in time")
            .expect("listing");
        l.keys.sort();
        l
    };
    let l = list("", 10).await;
    assert!(l.keys.is_empty() && !l.truncated, "{}: {l:?}", h.name);

    for key in ["a.1", "a.2", "a.3", "ab", "b.1"] {
        kv.put(key, Bytes::from("v"), None).await.expect("put");
    }
    // Updated, deleted and expired keys.
    kv.put("a.1", Bytes::from("v2"), None).await.expect("put");
    kv.delete("a.2").await.expect("delete");
    let ttl = Duration::from_secs(1);
    let put_at = std::time::Instant::now();
    kv.put("a.ttl", Bytes::from("t"), Some(ttl))
        .await
        .expect("put ttl");
    let listed = list("a.", 10).await.keys;
    // The key lives for at least `ttl` from the put. A listing that a loaded machine delayed
    // past that may rightly lack it.
    if put_at.elapsed() < ttl || listed.len() == 3 {
        assert_eq!(listed, ["a.1", "a.3", "a.ttl"], "{}", h.name);
    } else {
        assert_eq!(listed, ["a.1", "a.3"], "{}", h.name);
    }
    tokio::time::sleep(Duration::from_millis(2_600)).await;

    let l = list("a.", 10).await;
    assert_eq!(l.keys, ["a.1", "a.3"], "{}", h.name);
    assert!(!l.truncated);
    assert_eq!(list("a", 10).await.keys, ["a.1", "a.3", "ab"], "{}", h.name);
    assert_eq!(list("", 10).await.keys, ["a.1", "a.3", "ab", "b.1"]);
    // The limit, and whether it cut anything.
    let l = list("", 4).await;
    assert!(l.keys.len() == 4 && !l.truncated, "{}: {l:?}", h.name);
    let l = list("", 3).await;
    assert!(l.keys.len() == 3 && l.truncated, "{}: {l:?}", h.name);
    let l = list("a.", 1).await;
    assert!(l.keys.len() == 1 && l.truncated, "{}: {l:?}", h.name);
    let l = list("", 0).await;
    assert!(l.keys.is_empty() && l.truncated, "{}: {l:?}", h.name);
    let l = list("nothing.", 0).await;
    assert!(l.keys.is_empty() && !l.truncated, "{}: {l:?}", h.name);

    // By cursor: ascending, exclusive, and every key reached however small the page.
    let after = async |prefix: &str, after: Option<&str>, limit: usize| {
        tokio::time::timeout(WAIT, kv.keys_after(prefix, after, limit))
            .await
            .expect("listing in time")
            .expect("listing")
    };
    for limit in [1, 2, 3, 10] {
        let mut all: Vec<String> = Vec::new();
        loop {
            let l = after("", all.last().map(String::as_str), limit).await;
            assert!(l.keys.len() <= limit, "{}: {l:?}", h.name);
            all.extend(l.keys);
            assert!(all.len() <= 4, "{}: {all:?}", h.name);
            if !l.truncated {
                break;
            }
        }
        assert_eq!(all, ["a.1", "a.3", "ab", "b.1"], "{} by {limit}", h.name);
    }
    let l = after("a.", Some("a.1"), 10).await;
    assert_eq!(l.keys, ["a.3"], "{}", h.name);
    assert!(!l.truncated);
    // `after` need not exist, nor be below the prefix.
    assert_eq!(after("a", Some("a.2"), 10).await.keys, ["a.3", "ab"]);
    assert!(after("a.", Some("b"), 10).await.keys.is_empty());
    let l = after("", Some("ab"), 0).await;
    assert!(l.keys.is_empty() && l.truncated, "{}: {l:?}", h.name);
    let l = after("", Some("b.1"), 0).await;
    assert!(l.keys.is_empty() && !l.truncated, "{}: {l:?}", h.name);

    // Everything deleted: an empty listing, not a hang.
    for key in ["a.1", "a.3", "ab", "b.1"] {
        kv.delete(key).await.expect("delete");
    }
    let l = list("", 10).await;
    assert!(l.keys.is_empty() && !l.truncated, "{}: {l:?}", h.name);
}

async fn start_time(h: &Harness, ns: &str) {
    let s = format!("{ns}_EV");
    h.provisioner
        .provision(&Topology {
            streams: vec![stream(&s, &[&format!("{ns}.ev.>")])],
            consumers: vec![consumer(&s, "all")],
            ..Default::default()
        })
        .await
        .expect("provision");
    let put = async |kind: &str, i: u32| {
        h.publisher
            .publish(msg(&format!("{ns}.ev.{kind}"), i))
            .await
            .expect("publish");
        // Distinct store times.
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    for i in 0..3 {
        put("http", i).await;
    }
    put("ssh", 3).await;
    put("http", 4).await;
    // The times are the ones the bus stored, not the test's clock.
    let all = h.consumers.bind_consumer(&s, "all").await.expect("bind");
    let got = all.fetch(10, WAIT).await.expect("fetch");
    assert_eq!(got.len(), 5, "{}", h.name);
    let at = got[3].published;
    let payloads = async |spec: StartTimeSpec| {
        let c = h.consumers.bind_from_time(&spec).await.expect("bind");
        let mut out = Vec::new();
        for d in c.fetch(10, Duration::from_secs(2)).await.expect("fetch") {
            out.push(String::from_utf8_lossy(&d.payload).into_owned());
            d.ack().await.expect("ack");
        }
        (c, out)
    };
    let (_, from) = payloads(StartTimeSpec::new(&s, at)).await;
    assert_eq!(from, ["payload-3", "payload-4"], "{}: at or after", h.name);
    let mut http = StartTimeSpec::new(&s, at);
    http.filter_subjects = vec![format!("{ns}.ev.http")];
    let (_, from) = payloads(http).await;
    assert_eq!(from, ["payload-4"], "{}: filtered", h.name);
    // Nothing that late yet: what arrives afterwards is delivered.
    let later = got[4].published + Duration::from_millis(5);
    let (c, from) = payloads(StartTimeSpec::new(&s, later)).await;
    assert!(from.is_empty(), "{}: {from:?}", h.name);
    put("http", 5).await;
    let next = c.fetch(10, WAIT).await.expect("fetch");
    assert_eq!(next.len(), 1, "{}", h.name);
    assert_eq!(next[0].payload, Bytes::from("payload-5"));
    // The durable consumer is not disturbed.
    let rest = all.fetch(10, WAIT).await.expect("fetch");
    assert_eq!(rest.len(), 1, "{}", h.name);
    // A missing stream is an error.
    let missing = h
        .consumers
        .bind_from_time(&StartTimeSpec::new(format!("{ns}_NOPE"), at))
        .await;
    assert!(missing.is_err(), "{}", h.name);
}

/// Runs every case, each in a fresh namespace derived from `prefix`.
pub async fn run_all(h: &Harness, prefix: &str) {
    publish_fetch_ack_in_order(h, &format!("{prefix}a")).await;
    batch_bounds_and_binary_payload(h, &format!("{prefix}b")).await;
    deduplication(h, &format!("{prefix}c")).await;
    errors(h, &format!("{prefix}d")).await;
    nak_with_delay(h, &format!("{prefix}e")).await;
    ack_wait_redelivery_and_in_progress(h, &format!("{prefix}f")).await;
    max_deliveries_dead_letters(h, &format!("{prefix}g")).await;
    ack_wait_expiry_dead_letters_on_fetch(h, &format!("{prefix}h")).await;
    explicit_dead_letter(h, &format!("{prefix}i")).await;
    durable_resume_and_independent_consumers(h, &format!("{prefix}j")).await;
    filter_subjects(h, &format!("{prefix}k")).await;
    key_value(h, &format!("{prefix}l")).await;
    key_listing(h, &format!("{prefix}m")).await;
    start_time(h, &format!("{prefix}n")).await;
}
