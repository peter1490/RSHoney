//! The shared delivery-semantics suite against a real NATS JetStream server in Docker, and
//! the write-only publisher test. Skipped when Docker or the image is unavailable.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use rsh_bus::jetstream::{
    JetStreamBus, JetStreamPublisher, NatsAuth, NatsConfig, PublishSettings, Secret,
};
use rsh_bus::{
    BusError, ConsumerSource, KvBucketSpec, KvSource, OutboundMessage, Provisioner, Publisher,
    StartTimeSpec, StorageKind, Telemetry, Topology,
};

use common::docker::NatsContainer;
use common::suite::{Harness, consumer, run_all, stream};

fn config(url: &str, user: &str, password: &str) -> NatsConfig {
    let mut c = NatsConfig::new(url);
    c.auth = NatsAuth::UserPassword {
        user: user.into(),
        password: Secret::Inline(password.into()),
    };
    c.request_timeout_ms = 2_000;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jetstream_suite_and_write_only_publisher() {
    let Some(nats) = NatsContainer::start().await else {
        eprintln!("rsh-bus: Docker unavailable; JetStream tests skipped");
        return;
    };
    let url = nats.url();
    let telemetry = Telemetry::default();
    let admin = JetStreamBus::connect(&config(&url, "admin", "adminpw"), telemetry.clone())
        .await
        .expect("admin connect");
    let publisher = JetStreamPublisher::connect(
        &config(&url, "admin", "adminpw"),
        PublishSettings::default(),
    )
    .await
    .expect("publisher connect");
    assert!(publisher.is_connected());
    let h = Harness {
        name: "jetstream",
        provisioner: Arc::new(admin.clone()),
        publisher: Arc::new(publisher),
        consumers: Arc::new(admin.clone()),
        kv: Arc::new(admin.clone()),
        metrics: telemetry.metrics.clone(),
    };
    run_all(&h, "j").await;

    write_only_publisher(&url, &admin).await;
    drop(nats);
}

/// A pull the server never answers (one that restarted has forgotten it) fails, so that the
/// reader is not held for ever. The server is paused: the connection stays and nothing comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pull_the_server_does_not_answer_fails() {
    let Some(nats) = NatsContainer::start().await else {
        eprintln!("rsh-bus: Docker unavailable; JetStream tests skipped");
        return;
    };
    let config = config(&nats.url(), "admin", "adminpw");
    let bus = JetStreamBus::connect(&config, Telemetry::default())
        .await
        .expect("connect");
    bus.provision(&Topology {
        streams: vec![stream("SILENT", &["silent.>"])],
        consumers: vec![consumer("SILENT", "reader")],
        ..Topology::default()
    })
    .await
    .expect("provision");
    let reader = bus.bind_consumer("SILENT", "reader").await.expect("bind");
    nats.pause(true);
    // The fetch asks for a second; a pull is given up 30 s after what it asked for.
    let fetch = reader.fetch(10, Duration::from_secs(1));
    let answer = tokio::time::timeout(Duration::from_secs(45), fetch).await;
    nats.pause(false);
    match answer {
        Ok(Err(BusError::Backend(_))) => {}
        Ok(Ok(got)) => panic!("an answer from a paused server: {} messages", got.len()),
        Ok(Err(e)) => panic!("another error: {e}"),
        Err(_) => panic!("the fetch is still waiting"),
    }
}

/// A server of a JetStream domain, with its API also mapped to a prefix of our own.
const DOMAIN_CONF: &str = r#"
port: 4222
jetstream {
  domain: hub
  store_dir: "/tmp/js"
  max_memory_store: 64MB
  max_file_store: 256MB
}
authorization { users: [ { user: admin, password: adminpw } ] }
mappings: {
  "site.api.$KV.>": "$KV.>"
  "site.api.STREAM.>": "$JS.API.STREAM.>"
  "site.api.CONSUMER.>": "$JS.API.CONSUMER.>"
  "site.api.INFO": "$JS.API.INFO"
  "site.api.DIRECT.>": "$JS.API.DIRECT.>"
}
"#;

/// Publish, consume and the key-value store through a domain and through an API prefix; a
/// prefix nothing serves fails instead of falling back to the default one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jetstream_domain_and_api_prefix() {
    let Some(nats) = NatsContainer::start_with(DOMAIN_CONF).await else {
        eprintln!("rsh-bus: Docker unavailable; JetStream tests skipped");
        return;
    };
    let url = nats.url();
    let with = |domain: Option<&str>, prefix: Option<&str>| {
        let mut c = config(&url, "admin", "adminpw");
        c.jetstream_domain = domain.map(str::to_owned);
        c.jetstream_api_prefix = prefix.map(str::to_owned);
        c
    };
    for (n, cfg) in [with(Some("hub"), None), with(None, Some("site.api"))]
        .into_iter()
        .enumerate()
    {
        let ns = format!("d{n}");
        let bus = JetStreamBus::connect(&cfg, Telemetry::default())
            .await
            .expect("connect");
        let publisher = JetStreamPublisher::connect(&cfg, PublishSettings::default())
            .await
            .expect("publisher");
        let s = format!("{ns}_EV");
        bus.provision(&Topology {
            streams: vec![stream(&s, &[&format!("{ns}.ev.>")])],
            consumers: vec![consumer(&s, "c1")],
            kv_buckets: vec![KvBucketSpec {
                bucket: format!("{ns}_KV"),
                max_age_secs: 0,
                per_key_ttl: false,
                max_bytes: 0,
                max_value_bytes: 0,
                replicas: 1,
                storage: StorageKind::Memory,
            }],
        })
        .await
        .expect("provision");
        let ack = publisher
            .publish(OutboundMessage::new(format!("{ns}.ev.x"), "one").idempotency_key("k1"))
            .await
            .expect("publish");
        assert_eq!(ack.stream, s);
        let c = bus.bind_consumer(&s, "c1").await.expect("bind");
        let got = c.fetch(10, Duration::from_secs(3)).await.expect("fetch");
        assert_eq!(got.len(), 1);
        for d in got {
            d.ack().await.expect("ack");
        }
        let later = bus
            .bind_from_time(&StartTimeSpec::new(&s, std::time::UNIX_EPOCH))
            .await
            .expect("start-time consumer");
        let got = later
            .fetch(10, Duration::from_secs(3))
            .await
            .expect("fetch");
        assert_eq!(got.len(), 1);
        let kv = bus.open_kv(&format!("{ns}_KV")).await.expect("open");
        kv.put("a.b", Bytes::from_static(b"v"), None)
            .await
            .expect("put");
        assert_eq!(
            kv.get("a.b").await.expect("get").map(|e| e.value),
            Some(Bytes::from_static(b"v"))
        );
        assert_eq!(kv.keys("a.", 10).await.expect("keys").keys, ["a.b"]);
        kv.delete("a.b").await.expect("delete");
        assert_eq!(kv.get("a.b").await.expect("get"), None);
    }
    for cfg in [with(Some("elsewhere"), None), with(None, Some("no.api"))] {
        let bus = JetStreamBus::connect(&cfg, Telemetry::default())
            .await
            .expect("connect");
        let r = bus
            .provision(&Topology {
                streams: vec![stream("LOST", &["lost.>"])],
                ..Default::default()
            })
            .await;
        assert!(r.is_err(), "{r:?}");
    }
    drop(nats);
}

async fn write_only_publisher(url: &str, admin: &JetStreamBus) {
    admin
        .provision(&Topology {
            streams: vec![stream("FARM", &["rsh.farm.>"])],
            consumers: vec![consumer("FARM", "ingest")],
            ..Default::default()
        })
        .await
        .expect("provision");

    let mut farm_cfg = config(url, "farm", "farmpw");
    farm_cfg.inbox_prefix = Some("_INBOX_farm".into());
    farm_cfg.request_timeout_ms = 1_000;

    // Publishing with the write-only credential works and is acknowledged.
    let farm = JetStreamPublisher::connect(
        &farm_cfg,
        PublishSettings {
            max_retries: 0,
            ..PublishSettings::default()
        },
    )
    .await
    .expect("farm connect");
    let ack = farm
        .publish(
            OutboundMessage::new("rsh.farm.http", Bytes::from_static(b"{\"e\":1}"))
                .idempotency_key("farm-1"),
        )
        .await
        .expect("write-only publish");
    assert_eq!(ack.stream, "FARM");

    // It cannot publish elsewhere.
    let r = farm.publish(OutboundMessage::new("rsh.other.x", "x")).await;
    assert!(r.is_err(), "publish outside the allowed subjects must fail");

    // It cannot consume: no API access to bind, provision or pull.
    let farm_bus = JetStreamBus::connect(&farm_cfg, Telemetry::default())
        .await
        .expect("farm connect");
    assert!(farm_bus.bind_consumer("FARM", "ingest").await.is_err());
    assert!(
        farm_bus
            .provision(&Topology {
                streams: vec![stream("EVIL", &["evil.>"])],
                ..Default::default()
            })
            .await
            .is_err()
    );
    let pull = farm_bus
        .client()
        .request(
            "$JS.API.CONSUMER.MSG.NEXT.FARM.ingest",
            Bytes::from_static(b"{\"batch\":1,\"no_wait\":true}"),
        )
        .await;
    assert!(pull.is_err(), "direct pull request must be refused");
    // Nor read the event subjects directly.
    let mut sub = farm_bus
        .client()
        .subscribe("rsh.farm.>")
        .await
        .expect("subscribe call");
    admin
        .publish(OutboundMessage::new("rsh.farm.ssh", "secret").idempotency_key("adm-1"))
        .await
        .expect("admin publish");
    let leaked = tokio::time::timeout(Duration::from_millis(800), sub.next()).await;
    assert!(
        !matches!(leaked, Ok(Some(_))),
        "write-only credential must not receive events"
    );

    // The privileged side receives what the farm wrote.
    let c = admin.bind_consumer("FARM", "ingest").await.expect("bind");
    let got = c.fetch(10, Duration::from_secs(3)).await.expect("fetch");
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].payload, Bytes::from_static(b"{\"e\":1}"));
    for d in got {
        d.ack().await.expect("ack");
    }
}
