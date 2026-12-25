//! Ordered publishing through atomic batches, and key listing filtered by the server, against
//! a real NATS 2.12 server in Docker. Skipped when Docker or the image is unavailable.

mod common;

use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use rsh_bus::jetstream::{
    JetStreamBus, JetStreamPublisher, NatsAuth, NatsConfig, PublishSettings, Secret,
};
use rsh_bus::{
    Attempt, BusError, KvBucketSpec, KvSource, OutboundMessage, Provisioner, Publisher,
    StorageKind, Telemetry, Topology,
};

use common::docker::NatsContainer;
use common::suite::stream;

const WAIT: Duration = Duration::from_secs(5);

fn config(url: &str) -> NatsConfig {
    let mut c = NatsConfig::new(url);
    c.auth = NatsAuth::UserPassword {
        user: "admin".into(),
        password: Secret::Inline("adminpw".into()),
    };
    c.request_timeout_ms = 2_000;
    c
}

struct Setup {
    nats: NatsContainer,
    bus: JetStreamBus,
    publisher: JetStreamPublisher,
    raw: async_nats::Client,
}

async fn setup() -> Option<Setup> {
    let nats = NatsContainer::start().await?;
    let config = config(&nats.url());
    let bus = JetStreamBus::connect(&config, Telemetry::default())
        .await
        .expect("connect");
    let publisher = JetStreamPublisher::connect(&config, PublishSettings::default())
        .await
        .expect("publisher");
    let raw = async_nats::ConnectOptions::with_user_and_password("admin".into(), "adminpw".into())
        .connect(nats.url())
        .await
        .expect("raw client");
    Some(Setup {
        nats,
        bus,
        publisher,
        raw,
    })
}

async fn provision(bus: &JetStreamBus, streams: &[(&str, &str, u32)]) {
    bus.provision(&Topology {
        streams: streams
            .iter()
            .map(|(name, subject, max)| {
                let mut s = stream(name, &[subject]);
                s.max_message_bytes = *max;
                s
            })
            .collect(),
        ..Topology::default()
    })
    .await
    .expect("provision");
}

fn message(subject: &str, id: &str, payload: &str) -> OutboundMessage {
    let mut m = OutboundMessage::new(subject, Bytes::from(payload.to_owned()));
    m.headers.insert("Nats-Msg-Id", id);
    m
}

/// Messages `from..to` of `subject`, each with its number as payload and in its key.
fn numbered(subject: &str, from: usize, to: usize) -> Vec<OutboundMessage> {
    (from..to)
        .map(|n| message(subject, &format!("{subject}-{n}"), &n.to_string()))
        .collect()
}

struct Stored {
    payload: String,
    /// The batch it was stored in, if it came in one.
    batch: Option<String>,
}

async fn stored(raw: &async_nats::Client, name: &str) -> Vec<Stored> {
    let js = async_nats::jetstream::new(raw.clone());
    let mut stream = js.get_stream(name).await.expect("stream");
    let last = stream.info().await.expect("info").state.last_sequence;
    let mut out = Vec::new();
    for sequence in 1..=last {
        let m = stream.get_raw_message(sequence).await.expect("message");
        out.push(Stored {
            payload: String::from_utf8_lossy(&m.payload).into_owned(),
            batch: m.headers.get("Nats-Batch-Id").map(|v| v.to_string()),
        });
    }
    out
}

fn payloads(stored: &[Stored]) -> Vec<String> {
    stored.iter().map(|s| s.payload.clone()).collect()
}

fn numbers(from: usize, to: usize) -> Vec<String> {
    (from..to).map(|n| n.to_string()).collect()
}

fn all_ok(out: &[Attempt]) -> bool {
    out.iter()
        .all(|a| a.outcome.as_ref().is_ok_and(|k| !k.duplicate))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordered_batch_is_stored_together_and_in_order() {
    let Some(s) = setup().await else {
        return; // `start` said why
    };
    provision(&s.bus, &[("ORD", "ord.>", 0)]).await;
    assert!(s.publisher.batches_in_order());

    // The stream behind a subject is learnt from the first message, which goes alone.
    let first = numbered("ord.a", 0, 6);
    let out = s.publisher.publish_ordered(&first, WAIT).await;
    assert!(out.len() == 6 && all_ok(&out), "{out:?}");
    let kept = stored(&s.raw, "ORD").await;
    assert_eq!(payloads(&kept), numbers(0, 6));
    assert!(kept[0].batch.is_none(), "the first goes alone");
    let batch = kept[1].batch.clone().expect("a batch");
    assert!(kept[1..].iter().all(|m| m.batch.as_ref() == Some(&batch)));

    // More than one batch's worth: two batches, and the order is that of the messages.
    let many = numbered("ord.a", 6, 606);
    let out = s.publisher.publish_ordered(&many, WAIT).await;
    assert!(out.len() == 600 && all_ok(&out), "{}", out.len());
    let sequences: Vec<u64> = out
        .iter()
        .map(|a| a.outcome.as_ref().expect("stored").sequence)
        .collect();
    assert_eq!(sequences, (7..=606).collect::<Vec<_>>());
    let kept = stored(&s.raw, "ORD").await;
    assert_eq!(payloads(&kept), numbers(0, 606));
    let batches: std::collections::BTreeSet<_> = kept[6..]
        .iter()
        .map(|m| m.batch.clone().expect("batched"))
        .collect();
    assert_eq!(batches.len(), 3, "600 messages in batches of at most 256");
    drop(s.nats);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_message_leaves_the_others_in_order() {
    let Some(s) = setup().await else {
        return; // `start` said why
    };
    provision(&s.bus, &[("SMALL", "small.>", 200)]).await;
    let out = s
        .publisher
        .publish_ordered(&numbered("small.a", 0, 1), WAIT)
        .await;
    assert!(all_ok(&out), "{out:?}");

    let mut batch = numbered("small.a", 1, 6);
    batch[2] = message("small.a", "too-big", &"x".repeat(400));
    let out = s.publisher.publish_ordered(&batch, WAIT).await;
    assert_eq!(out.len(), 5, "{out:?}");
    for (n, attempt) in out.iter().enumerate() {
        match &attempt.outcome {
            Ok(_) => assert_ne!(n, 2),
            Err(e) => assert!(n == 2 && !e.is_transient(), "{n}: {e}"),
        }
    }
    assert_eq!(
        payloads(&stored(&s.raw, "SMALL").await),
        ["0", "1", "2", "4", "5"]
    );
    drop(s.nats);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_without_atomic_publish_is_published_one_at_a_time() {
    let Some(s) = setup().await else {
        return; // `start` said why
    };
    provision(&s.bus, &[("PLAIN", "plain.>", 0)]).await;
    // As a stream made by someone else might be.
    let js = async_nats::jetstream::new(s.raw.clone());
    let mut config = js
        .get_stream("PLAIN")
        .await
        .expect("stream")
        .info()
        .await
        .expect("info")
        .config
        .clone();
    assert!(config.allow_atomic_publish, "provisioned streams allow it");
    config.allow_atomic_publish = false;
    js.update_stream(config).await.expect("update");

    let out = s
        .publisher
        .publish_ordered(&numbered("plain.a", 0, 5), WAIT)
        .await;
    assert!(out.len() == 5 && all_ok(&out), "{out:?}");
    let out = s
        .publisher
        .publish_ordered(&numbered("plain.a", 5, 9), WAIT)
        .await;
    assert!(out.len() == 4 && all_ok(&out), "{out:?}");
    let kept = stored(&s.raw, "PLAIN").await;
    assert_eq!(payloads(&kept), numbers(0, 9));
    assert!(kept.iter().all(|m| m.batch.is_none()));
    drop(s.nats);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_streams_in_one_list_each_keep_their_order() {
    let Some(s) = setup().await else {
        return; // `start` said why
    };
    provision(&s.bus, &[("LEFT", "left.>", 0), ("RIGHT", "right.>", 0)]).await;
    let mixed = |from: usize| -> Vec<OutboundMessage> {
        (from..from + 12)
            .map(|n| {
                // Runs of three for each stream in turn.
                let subject = if (n / 3) % 2 == 0 {
                    "left.a"
                } else {
                    "right.a"
                };
                message(subject, &format!("m-{n}"), &n.to_string())
            })
            .collect()
    };
    for from in [0, 12] {
        let out = s.publisher.publish_ordered(&mixed(from), WAIT).await;
        assert!(out.len() == 12 && all_ok(&out), "{out:?}");
    }
    let expected = |parity: usize| -> Vec<String> {
        (0..24)
            .filter(|n| (n / 3) % 2 == parity)
            .map(|n| n.to_string())
            .collect()
    };
    assert_eq!(payloads(&stored(&s.raw, "LEFT").await), expected(0));
    assert_eq!(payloads(&stored(&s.raw, "RIGHT").await), expected(1));
    drop(s.nats);
}

/// A server that stops answering: nothing after the first unanswered message is sent, so that
/// what is sent again later is stored in the order it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_server_stops_the_list_at_its_first_message() {
    let Some(s) = setup().await else {
        return; // `start` said why
    };
    provision(&s.bus, &[("HELD", "held.>", 0)]).await;
    let out = s
        .publisher
        .publish_ordered(&numbered("held.a", 0, 2), WAIT)
        .await;
    assert!(all_ok(&out), "{out:?}");
    s.nats.pause(true);
    let rest = numbered("held.a", 2, 8);
    let out = s
        .publisher
        .publish_ordered(&rest, Duration::from_millis(500))
        .await;
    s.nats.pause(false);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(
        matches!(&out[0].outcome, Err(e) if e.is_transient()),
        "{out:?}"
    );
    // Sent again once it answers. Messages the paused server still takes in are known by
    // their keys.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let out = s.publisher.publish_ordered(&rest, WAIT).await;
    assert!(
        out.len() == 6 && out.iter().all(|a| a.outcome.is_ok()),
        "{out:?}"
    );
    assert_eq!(payloads(&stored(&s.raw, "HELD").await), numbers(0, 8));
    drop(s.nats);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_listing_asks_the_server_for_the_prefix_only() {
    let Some(s) = setup().await else {
        return; // `start` said why
    };
    s.bus
        .provision(&Topology {
            kv_buckets: vec![KvBucketSpec {
                bucket: "listed".into(),
                max_age_secs: 0,
                per_key_ttl: false,
                max_bytes: 0,
                max_value_bytes: 0,
                replicas: 1,
                storage: StorageKind::Memory,
            }],
            ..Topology::default()
        })
        .await
        .expect("provision");
    let kv = s.bus.open_kv("listed").await.expect("bucket");
    for n in 0..40 {
        kv.put(&format!("asn.{n}"), Bytes::from_static(b"a"), None)
            .await
            .expect("put");
    }
    for key in ["ip.one", "ip.two", "ip.two", "ip.gone", "ipx.three"] {
        kv.put(key, Bytes::from_static(b"b"), None)
            .await
            .expect("put");
    }
    kv.delete("ip.gone").await.expect("delete");

    // What consumers the listing asks for.
    let mut asked = s
        .raw
        .subscribe("$JS.API.CONSUMER.CREATE.>")
        .await
        .expect("subscribe");
    // `flush` only writes the socket buffer, and the listing comes over another connection:
    // an answer on this one shows that the server has taken the subscription in.
    s.raw
        .request("$JS.API.INFO", Bytes::new())
        .await
        .expect("a round trip");

    let listed = kv.keys("ip.", 100).await.expect("keys");
    let mut keys = listed.keys.clone();
    keys.sort();
    assert_eq!(keys, ["ip.one", "ip.two"]);
    assert!(!listed.truncated);
    let request = tokio::time::timeout(WAIT, asked.next())
        .await
        .expect("a request")
        .expect("open");
    let body: serde_json::Value = serde_json::from_slice(&request.payload).expect("json");
    let config = &body["config"];
    assert_eq!(config["filter_subject"], "$KV.listed.ip.>", "{body}");
    assert_eq!(config["headers_only"], true, "{body}");

    // A prefix that ends inside a token is matched by the whole tokens before it.
    let listed = kv.keys("ip", 100).await.expect("keys");
    let mut keys = listed.keys.clone();
    keys.sort();
    assert_eq!(keys, ["ip.one", "ip.two", "ipx.three"]);
    let request = tokio::time::timeout(WAIT, asked.next())
        .await
        .expect("a request")
        .expect("open");
    let body: serde_json::Value = serde_json::from_slice(&request.payload).expect("json");
    assert_eq!(body["config"]["filter_subject"], "$KV.listed.>", "{body}");

    // Nothing under a prefix no key has.
    let none = kv.keys("zz.", 100).await.expect("keys");
    assert!(none.keys.is_empty() && !none.truncated);
    let limited = kv.keys("asn.", 10).await.expect("keys");
    assert!(limited.keys.len() == 10 && limited.truncated);
    assert!(matches!(
        s.bus.open_kv("missing").await,
        Err(BusError::BucketNotFound(_))
    ));
    drop(s.nats);
}
