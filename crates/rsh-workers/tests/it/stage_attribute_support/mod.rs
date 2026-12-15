//! Support shared by the `attribute` and `novelty` stage tests: fixture paths, event builders
//! and a kill/restart driver over the in-memory bus (the pattern of `tests/resilience.rs`).
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsh_base::{CapturedCredential, CapturedSecret, Env, TestEnv};
use rsh_bus::memory::MemoryBus;
use rsh_bus::{
    ConsumerSource, ConsumerSpec, OutboundMessage, Provisioner, Publisher, StorageKind, StreamSpec,
    Telemetry, Topology,
};
use rsh_core::event::{CredentialAttempt, HeaderField, HttpDetail};
use rsh_core::{Dataset, Event};
use rsh_credintel::{InMemoryKeyProvider, KeyId, KeyProvider};
use rsh_workers::harness::TEST_START_UNIX_SECS;
use rsh_workers::pipeline::{Pipeline, PipelineBuilder, PipelineConfig};
use rsh_workers::records::DerivedRecord;
use rsh_workers::sinks::{MemoryDerivedStore, MemoryEventStore, MemoryPublisher, Sinks};
use rsh_workers::source::BusSource;
use rsh_workers::stage::Services;
use rsh_workers::stages::credentials::CredentialSources;
use rsh_workers::state::{MemoryStateBackend, StateBackend};

use crate::support;

/// Absolute path of a fixture of `stage` (`attribute` or `novelty`).
pub fn fixture(stage: &str, name: &str) -> String {
    format!(
        "{}/tests/fixtures/stage-{stage}/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// The `stages.attribute` section using every illustrative fixture.
pub fn attribute_config() -> serde_json::Value {
    serde_json::json!({
        "rules": [fixture("attribute", "illustrative-rules.yaml")],
        "classifier_file": fixture("attribute", "illustrative-classifier.yaml"),
        "actors_file": fixture("attribute", "illustrative-actors.yaml"),
    })
}

/// Fixed credential keys, so that credential events go through the credentials stage.
pub fn services() -> Services {
    let k = InMemoryKeyProvider::new();
    k.add_encryption_key(KeyId::new("enc-test"), [7u8; 32], true);
    k.add_pepper(KeyId::new("pep-test"), [9u8; 32], true);
    let keys: Arc<dyn KeyProvider> = Arc::new(k);
    Services::new().with(CredentialSources {
        keys: Some(keys),
        ..CredentialSources::default()
    })
}

/// rsh-core's HTTP sample, re-addressed, requesting `target` with user agent `ua`.
pub fn http(target: &str, ua: &str, sid: &str, ip: &str, decoy: &str, secs: i64, n: u64) -> Event {
    let mut ev = support::sample(Dataset::Http);
    let url = ev.url.get_or_insert_with(Default::default);
    url.original = Some(target.to_owned());
    url.path = Some(target.split('?').next().unwrap_or_default().to_owned());
    url.query = target.split_once('?').map(|(_, q)| q.to_owned());
    ev.user_agent.get_or_insert_with(Default::default).original = Some(ua.to_owned());
    let d = ev.rshoney.http.get_or_insert_with(HttpDetail::default);
    d.request_headers = Some(vec![
        HeaderField {
            name: Some("Host".into()),
            value: Some("198.51.100.20".into()),
            ..Default::default()
        },
        HeaderField {
            name: Some("User-Agent".into()),
            value: Some(ua.to_owned()),
            ..Default::default()
        },
    ]);
    support::readdress(ev, sid, ip, decoy, secs, n)
}

/// rsh-core's SSH sample, re-addressed, executing `command`.
pub fn ssh_exec(command: &str, sid: &str, ip: &str, decoy: &str, secs: i64, n: u64) -> Event {
    let mut ev = support::sample(Dataset::Ssh);
    if let Some(e) = ev.rshoney.ssh.as_mut().and_then(|s| s.exec.as_mut()) {
        e.command = Some(command.to_owned());
    }
    support::readdress(ev, sid, ip, decoy, secs, n)
}

/// A password attempt carrying `pw` in clear, as the farm hands it over.
pub fn credential(
    user: &str,
    pw: &str,
    sid: &str,
    ip: &str,
    decoy: &str,
    secs: i64,
    n: u64,
) -> Event {
    let mut ev = support::sample(Dataset::Credential);
    let cap = CapturedCredential {
        mechanism: "password".into(),
        username: Some(user.into()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::Plaintext {
            password: pw.into(),
        },
    };
    let a = CredentialAttempt::from_captured("ssh", &cap, None);
    ev.user = a.user;
    ev.rshoney.credential = Some(a.credential);
    support::readdress(ev, sid, ip, decoy, secs, n)
}

/// Findings raised by `stage`, as `(key, kind, detail)`.
pub fn findings_of(
    records: &[(String, DerivedRecord)],
    stage: &str,
) -> Vec<(String, String, serde_json::Value)> {
    records
        .iter()
        .filter_map(|(k, d)| match d {
            DerivedRecord::Finding(f) if f.stage == stage => {
                Some((k.clone(), f.kind.clone(), f.detail.clone()))
            }
            _ => None,
        })
        .collect()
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
    let benv = Arc::new(TestEnv::new(TEST_START_UNIX_SECS, 99));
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
                .producer_id("farm-1")
                .schema_version("1")
                .idempotency_key(format!("m{i}")),
        )
        .await
        .unwrap();
    }
    (bus, benv)
}

/// Sinks and state of one run.
#[derive(Clone)]
pub struct Stores {
    /// Stored events.
    pub events: MemoryEventStore,
    /// Derived records.
    pub derived: MemoryDerivedStore,
    /// Published records.
    pub published: MemoryPublisher,
    /// Checkpoints.
    pub state: MemoryStateBackend,
}

impl Stores {
    /// Empty stores.
    pub fn new() -> Self {
        Self {
            events: MemoryEventStore::new(1_000_000),
            derived: MemoryDerivedStore::new(1_000_000),
            published: MemoryPublisher::new(1_000_000),
            state: MemoryStateBackend::new(),
        }
    }
}

/// What a pipeline of the kill/restart driver is built with.
pub type Setup = Arc<dyn Fn() -> (BTreeMap<String, serde_json::Value>, Services) + Send + Sync>;

async fn start(bus: &Arc<MemoryBus>, stores: &Stores, batch: usize, setup: &Setup) -> Pipeline {
    let consumer = bus.bind_consumer("EVENTS", "ingest").await.unwrap();
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(TEST_START_UNIX_SECS + 60, 5));
    let (configs, services) = setup();
    PipelineBuilder::new(env)
        .stage_configs(configs)
        .services(services)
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

/// Runs `msgs` once uninterrupted, then `rounds` times with kills at pseudo-random points,
/// and asserts every round stored, derived and published exactly what the reference did, and
/// that some restarts resumed from a checkpoint holding lane state of a `watch` stage.
/// Returns the reference stores.
pub async fn kill_restart_matches_reference(
    msgs: &[Vec<u8>],
    setup: Setup,
    rounds: usize,
    watch: &[&str],
) -> Stores {
    let n = msgs.len();
    let (bus, _) = loaded_bus(msgs).await;
    let reference = Stores::new();
    let p = start(&bus, &reference, 64, &setup).await;
    complete(p, &reference, n).await;
    assert_eq!(reference.events.conflicts(), 0);

    let mut restored_with_state = 0u32;
    let mut seed: u64 = 0xa77e;
    let mut next = |m: u64| {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) % m.max(1)
    };
    for round in 0..rounds {
        let (bus, benv) = loaded_bus(msgs).await;
        let run = Stores::new();
        let kills = 1 + next(3);
        for k in 0..kills {
            let batch = 1 + next(32) as usize;
            let p = start(&bus, &run, batch, &setup).await;
            let target = run.events.len() + 1 + next((n / 3) as u64) as usize;
            let deadline = Instant::now() + Duration::from_secs(30);
            while run.events.len() < target.min(n) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            // The first kill of a round follows a checkpoint; the others fall where they fall.
            if k == 0 {
                p.checkpoint().await.unwrap();
            }
            if next(2) == 0 {
                tokio::time::sleep(Duration::from_millis(next(20))).await;
            }
            p.kill().await;
            if let Some(c) = run.state.load_latest().await.unwrap()
                && c.stages
                    .iter()
                    .any(|st| watch.contains(&st.stage.as_str()) && !st.data.is_empty())
            {
                restored_with_state += 1;
            }
            benv.advance(Duration::from_secs(31));
        }
        let p = start(&bus, &run, 1 + next(32) as usize, &setup).await;
        complete(p, &run, n).await;
        assert_eq!(run.events.conflicts(), 0, "round {round}: event conflicts");
        assert_eq!(
            run.derived.conflicts(),
            0,
            "round {round}: record conflicts"
        );
        assert_eq!(
            run.events.by_key(),
            reference.events.by_key(),
            "round {round}: events"
        );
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
    assert!(
        restored_with_state > 0,
        "no restart resumed from lane state of {watch:?}"
    );
    reference
}
