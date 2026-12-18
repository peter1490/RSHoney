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
use rsh_bus::{ConsumerSource, OutboundMessage, Provisioner, Publisher, Telemetry, Topology};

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
