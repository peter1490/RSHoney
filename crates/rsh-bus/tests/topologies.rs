//! The bus reached through other NATS topologies, on real servers: a leaf node in front of
//! the server that holds JetStream, and accounts that only import it. Skipped when Docker or
//! the image is unavailable.

mod common;

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use futures::StreamExt;
use rsh_bus::jetstream::{
    JetStreamBus, JetStreamPublisher, NatsAuth, NatsConfig, PublishSettings, Secret,
};
use rsh_bus::{
    ConsumerSource, KvBucketSpec, KvEvent, KvSource, OutboundMessage, Provisioner, Publisher,
    StartTimeSpec, StorageKind, Telemetry, Topology,
};

use common::docker::{NatsContainer, Network};
use common::suite::{consumer, stream};

const WAIT: Duration = Duration::from_secs(5);

fn config(url: &str, user: &str, password: &str) -> NatsConfig {
    let mut c = NatsConfig::new(url);
    c.auth = NatsAuth::UserPassword {
        user: user.into(),
        password: Secret::Inline(password.into()),
    };
    c.request_timeout_ms = 3_000;
    c
}

fn bucket(name: &str) -> KvBucketSpec {
    KvBucketSpec {
        bucket: name.into(),
        max_age_secs: 0,
        per_key_ttl: true,
        max_bytes: 0,
        max_value_bytes: 0,
        replicas: 1,
        storage: StorageKind::Memory,
    }
}

fn event(subject: &str, n: u32) -> OutboundMessage {
    OutboundMessage::new(subject, n.to_string()).idempotency_key(format!("{subject}-{n}"))
}

/// Everything the platform side does, through whatever `cfg` reaches the server: provision,
/// publish one by one and in an ordered batch, consume and acknowledge, dead-letter, replay
/// from a time, and every key-value operation including the listings.
async fn use_everything(cfg: &NatsConfig, publisher: &dyn Publisher, ns: &str) {
    let bus = JetStreamBus::connect(cfg, Telemetry::default())
        .await
        .expect("connect");
    let events = format!("{ns}_EV");
    let dead = format!("{ns}_DLQ");
    let mut reader = consumer(&events, "c1");
    reader.dead_letter_subject = Some(format!("rsh.farm.{ns}.dead"));
    bus.provision(&Topology {
        streams: vec![
            stream(&events, &[&format!("rsh.farm.{ns}.ev.>")]),
            stream(&dead, &[&format!("rsh.farm.{ns}.dead")]),
        ],
        consumers: vec![reader, consumer(&dead, "d1")],
        kv_buckets: vec![bucket(&format!("{ns}_KV"))],
    })
    .await
    .expect("provision");

    let subject = format!("rsh.farm.{ns}.ev.x");
    let first = publisher
        .publish(event(&subject, 0))
        .await
        .expect("publish");
    assert_eq!(first.stream, events);
    let batch: Vec<OutboundMessage> = (1..10).map(|n| event(&subject, n)).collect();
    let attempts = publisher.publish_ordered(&batch, WAIT).await;
    let sequences: Vec<u64> = attempts
        .iter()
        .map(|a| a.outcome.as_ref().expect("stored").sequence)
        .collect();
    assert_eq!(sequences, (2..=10).collect::<Vec<_>>());
    // Again: every one is known.
    let again = publisher.publish_ordered(&batch, WAIT).await;
    assert_eq!(again.len(), 9);
    assert!(
        again
            .iter()
            .all(|a| a.outcome.as_ref().is_ok_and(|k| k.duplicate)),
        "{again:?}"
    );

    let c = bus.bind_consumer(&events, "c1").await.expect("bind");
    let mut seen = Vec::new();
    while seen.len() < 10 {
        let got = c.fetch(10, WAIT).await.expect("fetch");
        assert!(!got.is_empty(), "{seen:?}");
        for d in got {
            seen.push(String::from_utf8_lossy(&d.payload).into_owned());
            if d.payload.as_ref() == b"9" {
                d.dead_letter("test").await.expect("dead letter");
            } else {
                d.ack().await.expect("ack");
            }
        }
    }
    assert_eq!(seen, (0..10).map(|n| n.to_string()).collect::<Vec<_>>());
    // The acknowledgements arrived: nothing is redelivered after the ack wait.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let left = c
        .fetch(10, Duration::from_millis(500))
        .await
        .expect("fetch");
    assert!(left.is_empty(), "{} redelivered", left.len());
    let d = bus.bind_consumer(&dead, "d1").await.expect("bind dlq");
    let quarantined = d.fetch(10, WAIT).await.expect("fetch dlq");
    assert_eq!(quarantined.len(), 1);
    for q in quarantined {
        assert_eq!(q.payload.as_ref(), b"9");
        q.ack().await.expect("ack");
    }

    let later = bus
        .bind_from_time(&StartTimeSpec::new(&events, UNIX_EPOCH))
        .await
        .expect("start-time consumer");
    let replay = later.fetch(20, WAIT).await.expect("replay");
    assert!(!replay.is_empty());

    let kv = bus.open_kv(&format!("{ns}_KV")).await.expect("open");
    let mut watch = kv.watch("a.>").await.expect("watch");
    let rev = kv
        .put("a.b", Bytes::from_static(b"v"), None)
        .await
        .expect("put");
    assert_eq!(
        kv.get("a.b").await.expect("get").map(|e| e.value),
        Some(Bytes::from_static(b"v"))
    );
    kv.compare_and_set("a.b", Bytes::from_static(b"w"), Some(rev), None)
        .await
        .expect("cas");
    kv.put(
        "a.c",
        Bytes::from_static(b"v"),
        Some(Duration::from_secs(60)),
    )
    .await
    .expect("put with ttl");
    kv.put("z", Bytes::from_static(b"v"), None)
        .await
        .expect("put");
    let seen = tokio::time::timeout(WAIT, watch.next())
        .await
        .expect("watch in time")
        .expect("watch item")
        .expect("watch");
    assert!(matches!(seen, KvEvent::Put(e) if e.key == "a.b"));
    let mut listed = kv.keys("a.", 10).await.expect("keys").keys;
    listed.sort();
    assert_eq!(listed, ["a.b", "a.c"]);
    let after = kv
        .keys_after("", Some("a.b"), 10)
        .await
        .expect("keys after");
    assert_eq!(after.keys, ["a.c", "z"]);
    kv.delete("a.b").await.expect("delete");
    assert_eq!(kv.get("a.b").await.expect("get"), None);
    assert_eq!(kv.keys("a.", 10).await.expect("keys").keys, ["a.c"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leaf_node_reaches_the_jetstream_of_its_hub() {
    let hub_conf = r#"
port: 4222
server_name: hub
jetstream { store_dir: "/tmp/js", domain: hub, max_memory_store: 64MB, max_file_store: 256MB }
accounts { RSH: { jetstream: enabled, users: [ { user: admin, password: adminpw } ] } }
leafnodes { port: 7422 }
"#;
    // The leaf node has a JetStream of its own, under its own domain.
    let leaf_conf = r#"
port: 4222
server_name: leaf
jetstream { store_dir: "/tmp/js", domain: leaf, max_memory_store: 64MB, max_file_store: 256MB }
accounts { RSH: { jetstream: enabled, users: [ { user: admin, password: adminpw } ] } }
leafnodes { remotes: [ { url: "nats://admin:adminpw@hub:7422", account: "RSH" } ] }
"#;
    let Some(network) = Network::create() else {
        eprintln!("SKIPPED: rsh-bus leaf-node test: no local NATS image (no Docker network)");
        return;
    };
    let Some(hub) = NatsContainer::start_on(hub_conf, Some((&network, "hub"))).await else {
        return; // `start_on` said why
    };
    let Some(leaf) = NatsContainer::start_on(leaf_conf, Some((&network, "leaf"))).await else {
        return;
    };
    let mut cfg = config(&leaf.url(), "admin", "adminpw");
    cfg.jetstream_domain = Some("hub".into());
    // The leaf connection is up once the hub's API answers through it.
    let probe = JetStreamBus::connect(&cfg, Telemetry::default())
        .await
        .expect("connect to the leaf");
    let mut up = false;
    for _ in 0..50 {
        if probe
            .context()
            .query_account()
            .await
            .is_ok_and(|a| a.domain.as_deref() == Some("hub"))
        {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(up, "the hub did not answer through the leaf node");

    let publisher = JetStreamPublisher::connect(&cfg, PublishSettings::default())
        .await
        .expect("publisher");
    use_everything(&cfg, &publisher, "leaf").await;

    // The streams are on the hub, none on the leaf.
    let on_hub = JetStreamBus::connect(
        &config(&hub.url(), "admin", "adminpw"),
        Telemetry::default(),
    )
    .await
    .expect("hub");
    on_hub
        .context()
        .get_stream("leaf_EV")
        .await
        .expect("on the hub");
    let mut own = config(&leaf.url(), "admin", "adminpw");
    own.jetstream_domain = Some("leaf".into());
    let on_leaf = JetStreamBus::connect(&own, Telemetry::default())
        .await
        .expect("leaf");
    assert!(on_leaf.context().get_stream("leaf_EV").await.is_err());
    drop((leaf, hub, network));
}

/// `DATA` holds JetStream. `PLATFORM` imports its API under `JS.data.API`; `FARM` imports
/// only the event subjects.
const ACCOUNTS: &str = r#"
port: 4222
jetstream { store_dir: "/tmp/js", max_memory_store: 64MB, max_file_store: 256MB }
accounts {
  DATA: {
    jetstream: enabled
    users: [ { user: admin, password: adminpw } ]
    exports: [
      { service: "$JS.API.>", response_type: stream }
      { service: "$JS.ACK.>" }
      { service: "$JS.FC.>" }
      { service: "$KV.>" }
      { service: "rsh.farm.>" }
      { stream: "_INBOX_platform.>" }
    ]
  }
  PLATFORM: {
    users: [ { user: platform, password: platformpw } ]
    imports: [
      { service: { account: DATA, subject: "$JS.API.>" }, to: "JS.data.API.>" }
      { service: { account: DATA, subject: "$KV.>" }, to: "JS.data.API.$KV.>" }
      { service: { account: DATA, subject: "$JS.ACK.>" } }
      { service: { account: DATA, subject: "$JS.FC.>" } }
      { service: { account: DATA, subject: "rsh.farm.>" } }
      { stream: { account: DATA, subject: "_INBOX_platform.>" } }
    ]
  }
  FARM: {
    users: [ {
      user: farm, password: farmpw,
      permissions: {
        publish: { allow: ["rsh.farm.>"] }
        subscribe: { allow: ["_INBOX_farm.>"] }
      }
    } ]
    imports: [ { service: { account: DATA, subject: "rsh.farm.>" } } ]
  }
}
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_account_uses_an_imported_jetstream() {
    let Some(nats) = NatsContainer::start_with(ACCOUNTS).await else {
        return; // `start_with` said why
    };
    let mut cfg = config(&nats.url(), "platform", "platformpw");
    cfg.jetstream_api_prefix = Some("JS.data.API".into());
    cfg.inbox_prefix = Some("_INBOX_platform".into());
    let publisher = JetStreamPublisher::connect(&cfg, PublishSettings::default())
        .await
        .expect("publisher");
    use_everything(&cfg, &publisher, "acc").await;

    // The farm's account publishes, in order and in batches, and reads nothing.
    let mut farm = config(&nats.url(), "farm", "farmpw");
    farm.inbox_prefix = Some("_INBOX_farm".into());
    let farm = JetStreamPublisher::connect(&farm, PublishSettings::default())
        .await
        .expect("farm");
    let farm = Arc::new(farm);
    let subject = "rsh.farm.acc.ev.farm";
    let batch: Vec<OutboundMessage> = (0..20).map(|n| event(subject, n)).collect();
    farm.publish(event(subject, 100)).await.expect("publish");
    let attempts = farm.publish_ordered(&batch, WAIT).await;
    assert_eq!(attempts.len(), 20);
    let sequences: Vec<u64> = attempts
        .iter()
        .map(|a| a.outcome.as_ref().expect("stored").sequence)
        .collect();
    assert!(
        sequences.windows(2).all(|w| w[1] == w[0] + 1),
        "{sequences:?}"
    );
    drop(nats);
}
