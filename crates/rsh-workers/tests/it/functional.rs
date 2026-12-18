//! Functional behaviour of the stages through the in-memory harness.

use crate::support;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use rsh_base::{CapturedCredential, CapturedSecret, Env};
use rsh_core::Dataset;
use rsh_core::event::{CredentialAttempt, SecretField};
use rsh_core::ports::ObjectStore;
use rsh_honeytoken::{
    Case, Discriminator, KeyEntry, KeyId, Keyring, KindClass, KindSpec, Minter, MinterConfig,
    NamedAlphabet, PlacementId,
};
use rsh_workers::harness::Harness;
use rsh_workers::item::WorkItem;
use rsh_workers::partition::Partition;
use rsh_workers::records::{CustomRecord, DerivedRecord, PlacementInfo};
use rsh_workers::stage::{
    FailurePolicy, Services, Stage, StageContext, StageError, StageRegistration, StageSpec,
};
use rsh_workers::stages::credentials::{CredentialSources, MemoryDefaultsSource};
use rsh_workers::stages::enrich::{MemoryPlacements, PlacementDirectory};
use rsh_workers::{Registry, StageSelection};

// ------------------------------------------------------------------------------------------
// Credentials: findings, protection, no clear secret anywhere
// ------------------------------------------------------------------------------------------

fn credential_event(
    user: &str,
    password: &str,
    sid: &str,
    ip: &str,
    decoy: &str,
    secs: i64,
    n: u64,
) -> rsh_core::Event {
    let mut ev = support::sample(Dataset::Credential);
    let cap = CapturedCredential {
        mechanism: "password".into(),
        username: Some(user.into()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::Plaintext {
            password: password.into(),
        },
    };
    let a = CredentialAttempt::from_captured("ssh", &cap, None);
    ev.user = a.user;
    ev.rshoney.credential = Some(a.credential);
    support::readdress(ev, sid, ip, decoy, secs, n)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn credential_findings_and_no_clear_secret_anywhere() {
    let logs = support::logs();
    let env = support::test_env(11);
    let sources = CredentialSources {
        defaults: Some(Arc::new(MemoryDefaultsSource::new(
            "descriptors:\n  - id: illustrative-admin\n    username: admin\n    password: \"Northwind2023!\"\n    source: \"UNVERIFIED — illustrative test descriptor\"\n",
        ))),
        ..CredentialSources::default()
    };
    let mut h = Harness::builder()
        .env(env.clone())
        .services(Services::new().with(sources))
        .start()
        .await
        .unwrap();
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let mut passwords = Vec::new();
    for i in 0..30u64 {
        let pw = format!("Winter{:04}!xq", 1000 + i);
        passwords.push(pw.clone());
        let ev = credential_event("admin", &pw, &sid, "203.0.113.9", &decoy, i as i64, i);
        h.send_event(&ev, "farm-1").await.unwrap();
    }
    // The planted sample secret too (a default credential), plus a short one.
    let ev = credential_event(
        "admin",
        support::SAMPLE_PASSWORD,
        &sid,
        "203.0.113.9",
        &decoy,
        40,
        100,
    );
    h.send_event(&ev, "farm-1").await.unwrap();
    passwords.push(support::SAMPLE_PASSWORD.to_owned());
    h.settle().await.unwrap();

    let stored = h.stored_events();
    let derived = h.derived();
    let published = h.published();
    let metrics = h.metrics().unwrap().render();
    let status = serde_json::to_vec(&h.metrics().unwrap().status()).unwrap();
    h.finish().await.unwrap();

    assert_eq!(stored.len(), 31);
    for (_, ev) in &stored {
        let c = ev.rshoney.credential.as_ref().unwrap();
        assert!(matches!(c.secret, Some(SecretField::Sealed(_))), "sealed");
        assert!(c.secret_hash.is_some());
        assert!(c.extra.contains_key("credintel"));
    }
    let kinds: Vec<String> = derived
        .iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Finding(f) => Some(f.kind.clone()),
            _ => None,
        })
        .collect();
    assert!(kinds.iter().any(|k| k == "brute_force"), "{kinds:?}");
    assert!(
        kinds.iter().any(|k| k == "default_credentials"),
        "{kinds:?}"
    );
    assert!(
        derived
            .iter()
            .filter(|(_, d)| matches!(d, DerivedRecord::Credential(_)))
            .count()
            == 31
    );

    // Search every byte that left the pipeline.
    let mut all = serde_json::to_vec(&(stored, derived, published)).unwrap();
    all.extend_from_slice(metrics.as_bytes());
    all.extend_from_slice(&status);
    let log_bytes = logs.bytes();
    assert!(!log_bytes.is_empty(), "logs were captured");
    all.extend_from_slice(&log_bytes);
    for pw in &passwords {
        assert!(
            !support::contains(&all, pw.as_bytes()),
            "secret found in outputs"
        );
    }
}

// ------------------------------------------------------------------------------------------
// Honeytokens
// ------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honeytoken_trips_in_credential_and_request_body() {
    let env = support::test_env(12);
    let spec = KindSpec::single(
        "test-api-key",
        KindClass::ApiKey,
        rsh_honeytoken::FormatSpec::charset("rshk_", NamedAlphabet::Base62, 30, Case::Sensitive),
    );
    let ring = Keyring::new(vec![KeyEntry::generate(KeyId(1), env.as_ref())]).unwrap();
    let minter = Minter::from_specs(ring, &[spec], MinterConfig::default()).unwrap();
    let p1 = minter.new_placement(PlacementId(41), env.as_ref()).unwrap();
    let p2 = minter.new_placement(PlacementId(42), env.as_ref()).unwrap();
    let t1 = minter
        .mint("test-api-key", &p1, &Discriminator::None, env.as_ref())
        .unwrap();
    let t2 = minter
        .mint("test-api-key", &p2, &Discriminator::None, env.as_ref())
        .unwrap();
    let scanner = Arc::new(minter.scanner(env.clone() as Arc<dyn Env>));
    let mut placements = HashMap::new();
    placements.insert(
        41,
        PlacementInfo {
            planted_in: Some("/etc/app/config.ini".into()),
            ..PlacementInfo::default()
        },
    );
    placements.insert(
        42,
        PlacementInfo {
            planted_in: Some("/backup/.env".into()),
            ..PlacementInfo::default()
        },
    );
    let objects: Arc<dyn ObjectStore> =
        Arc::new(rsh_core::ports::memory::MemoryObjectStore::default());
    let body = format!("{{\"token\":\"{}\"}}", t2.value);
    let stored_body = objects.put(Bytes::from(body.into_bytes())).await.unwrap();
    let services = Services::new()
        .with(scanner)
        .with(Arc::new(MemoryPlacements(placements)) as Arc<dyn PlacementDirectory>)
        .with(objects);
    let mut h = Harness::builder()
        .env(env.clone())
        .services(services)
        .start()
        .await
        .unwrap();
    let sid = support::session_id(&env);
    let decoy = support::decoy_id(&env);
    let ev = credential_event("svc-backup", &t1.value, &sid, "198.51.100.7", &decoy, 1, 1);
    h.send_event(&ev, "farm-1").await.unwrap();
    let mut http = support::readdress(
        support::sample(Dataset::Http),
        &sid,
        "198.51.100.7",
        &decoy,
        2,
        2,
    );
    http.rshoney
        .capture
        .get_or_insert_with(Default::default)
        .request_body_sha256 = Some(stored_body.sha256.to_string());
    h.send_event(&http, "farm-1").await.unwrap();
    h.settle().await.unwrap();
    let derived = h.derived();
    let stored = h.stored_events();
    h.finish().await.unwrap();

    let trips: Vec<_> = derived
        .iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::TokenTrip(t) => Some(t.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(trips.len(), 2, "{trips:?}");
    let mut places: Vec<_> = trips
        .iter()
        .map(|t| {
            (
                t.placement,
                t.planted.as_ref().and_then(|p| p.planted_in.clone()),
            )
        })
        .collect();
    places.sort();
    assert_eq!(
        places,
        vec![
            (41, Some("/etc/app/config.ini".to_owned())),
            (42, Some("/backup/.env".to_owned()))
        ]
    );
    // A honeytoken event per trip, stored beside the triggering events.
    let trip_events = stored
        .iter()
        .filter(|(_, e)| e.dataset() == Dataset::Honeytoken)
        .count();
    assert_eq!(trip_events, 2);
    // The planted value itself is in no output.
    let all = serde_json::to_vec(&(stored, derived)).unwrap();
    assert!(!support::contains(&all, t1.value.as_bytes()));
}

// ------------------------------------------------------------------------------------------
// Quarantine reasons
// ------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quarantine_reason_per_malformed_class() {
    let mut h = Harness::builder()
        .stage_config("ingest", serde_json::json!({ "max_event_bytes": 4096 }))
        .start()
        .await
        .unwrap();
    let good = serde_json::to_vec(&support::sample(Dataset::Http)).unwrap();
    let mut bad_session = support::sample(Dataset::Http);
    bad_session.rshoney.session.as_mut().unwrap().id = Some("ses_not-valid".into());
    type Case<'a> = (&'a str, Vec<u8>, Vec<(&'a str, &'a str)>);
    let cases: Vec<Case> = vec![
        ("empty", Vec::new(), vec![]),
        ("oversize", vec![b' '; 5000], vec![]),
        ("malformed_json", b"{\"@timestamp\": ".to_vec(), vec![]),
        ("schema_mismatch", b"{\"@timestamp\": 5}".to_vec(), vec![]),
        (
            "unknown_dataset",
            br#"{"@timestamp":"2026-12-14T03:00:00Z","event":{"dataset":"rshoney.nope"}}"#.to_vec(),
            vec![],
        ),
        (
            "invalid_value",
            serde_json::to_vec(&bad_session).unwrap(),
            vec![],
        ),
        (
            "unsupported_schema_version",
            good.clone(),
            vec![("Rsh-Schema-Version", "9")],
        ),
    ];
    let mut expect = HashMap::new();
    for (code, bytes, headers) in &cases {
        let n = h
            .send_raw_with(bytes.clone(), "farm-q", headers)
            .await
            .unwrap();
        expect.insert(n, *code);
    }
    h.send_raw(good, "farm-q").await.unwrap();
    h.settle().await.unwrap();
    let derived = h.derived();
    let stored = h.stored_events();
    let log = h.finish().await.unwrap();
    assert_eq!(stored.len(), 1, "the good event still goes through");
    let dl: HashMap<u64, String> = log.dead_letters().into_iter().collect();
    for (n, code) in &expect {
        let d = dl
            .get(n)
            .unwrap_or_else(|| panic!("message {n} ({code}) not dead-lettered"));
        assert!(d.contains("stage=ingest"), "{d}");
        assert!(d.contains(&format!("reason={code}")), "{code}: {d}");
    }
    let codes: Vec<String> = derived
        .iter()
        .filter_map(|(_, d)| match d {
            DerivedRecord::Quarantine(q) => Some(q.code.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(codes.len(), cases.len());
}

// ------------------------------------------------------------------------------------------
// Extension point, poison and panics
// ------------------------------------------------------------------------------------------

const TAG_SPEC: StageSpec = StageSpec {
    name: "test-tag",
    description: "test stage added only through the registry",
    needs: &[rsh_workers::item::caps::SESSION],
    produces: &[],
    after: &["sessionise"],
    before: &[],
    partition: Partition::Any,
    budget: Duration::from_secs(1),
    on_failure: FailurePolicy::QUARANTINE,
    sees_carriers: false,
    placeholder: false,
};

struct TagStage;

#[async_trait]
impl Stage for TagStage {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        _cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        let Some(ev) = item.event.as_ref() else {
            return Ok(());
        };
        if ev.url.as_ref().and_then(|u| u.path.as_deref()) == Some("/boom") {
            panic!("test stage panics on /boom");
        }
        let session = item
            .annotations
            .session
            .as_ref()
            .map(|s| s.session_id.clone());
        item.annotations.flag("test-tag", "tagged", None);
        item.derive(
            "test-tag",
            DerivedRecord::Custom(CustomRecord {
                kind: "test-tag.seen".into(),
                body: serde_json::json!({ "session": session }),
            }),
            false,
        );
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stage_added_through_registry_and_panics_are_contained() {
    let registry = Registry::builtin().with(StageRegistration::simple(TAG_SPEC, || TagStage));
    let env = support::test_env(13);
    let mut h = Harness::builder()
        .env(env.clone())
        .registry(registry)
        .start()
        .await
        .unwrap();
    let plan = h.running().unwrap().plan().to_vec();
    let pos = |n: &str| plan.iter().position(|s| s == n).unwrap();
    assert!(pos("test-tag") > pos("sessionise"), "{plan:?}");
    let decoy = support::decoy_id(&env);
    let mut boom_n = 0;
    for i in 0..20u64 {
        let sid = support::session_id(&env);
        let mut ev = support::readdress(
            support::sample(Dataset::Http),
            &sid,
            "192.0.2.10",
            &decoy,
            i as i64,
            i,
        );
        if i == 7 {
            ev.url.as_mut().unwrap().path = Some("/boom".into());
        }
        let n = h.send_event(&ev, "farm-1").await.unwrap();
        if i == 7 {
            boom_n = n;
        }
    }
    h.settle().await.unwrap();
    let stored = h.stored_events();
    let derived = h.derived();
    let log = h.finish().await.unwrap();
    assert_eq!(stored.len(), 19, "the lane continues after the panic");
    let custom = derived
        .iter()
        .filter(|(_, d)| matches!(d, DerivedRecord::Custom(c) if c.kind == "test-tag.seen"))
        .count();
    assert_eq!(custom, 19);
    for (_, ev) in &stored {
        let flags = ev.rshoney.extra["pipeline"]["flags"].to_string();
        assert!(flags.contains("tagged"));
    }
    let dl = log.dead_letters();
    assert_eq!(dl.len(), 1);
    assert_eq!(dl[0].0, boom_n);
    assert!(
        dl[0].1.contains("stage=test-tag") && dl[0].1.contains("reason=stage_panicked"),
        "{}",
        dl[0].1
    );
}

const HOOK_SPEC: StageSpec = StageSpec {
    name: "test-hook",
    description: "records the checkpoint hooks",
    needs: &[],
    produces: &[],
    after: &["sessionise"],
    before: &[],
    partition: Partition::Any,
    budget: Duration::from_secs(1),
    on_failure: FailurePolicy::QUARANTINE,
    sees_carriers: false,
    placeholder: false,
};

#[derive(Clone, Default)]
struct HookLog(Arc<Mutex<Vec<(&'static str, u64)>>>);

impl HookLog {
    fn push(&self, what: &'static str, id: u64) {
        if let Ok(mut g) = self.0.lock() {
            g.push((what, id));
        }
    }
    fn get(&self) -> Vec<(&'static str, u64)> {
        self.0.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

struct HookStage(HookLog);

#[async_trait]
impl Stage for HookStage {
    async fn process(
        &mut self,
        _item: &mut WorkItem,
        _cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        Ok(())
    }
    fn before_snapshot(&mut self, checkpoint: u64) {
        self.0.push("snapshot", checkpoint);
    }
    async fn on_checkpoint_committed(&mut self, checkpoint: u64) {
        self.0.push("committed", checkpoint);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_committed_hook_follows_every_durable_checkpoint() {
    let log = HookLog::default();
    let l2 = log.clone();
    let registry = Registry::builtin().with(StageRegistration::simple(HOOK_SPEC, move || {
        HookStage(l2.clone())
    }));
    let env = support::test_env(15);
    let mut h = Harness::builder()
        .env(env.clone())
        .registry(registry)
        .configure(|c| c.lanes = 1)
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let sid = support::session_id(&env);
    let mut ids = Vec::new();
    for round in 0..3u64 {
        for i in 0..5u64 {
            let ev = support::readdress(
                support::sample(Dataset::Http),
                &sid,
                "192.0.2.20",
                &decoy,
                (round * 5 + i) as i64,
                round * 5 + i,
            );
            h.send_event(&ev, "farm-1").await.unwrap();
        }
        h.settle().await.unwrap();
        let id = h.checkpoint().await.unwrap();
        ids.push(id);
        // The hook runs on the lane once the commit is announced.
        let deadline = Instant::now() + Duration::from_secs(10);
        while !log.get().contains(&("committed", id)) {
            assert!(
                Instant::now() < deadline,
                "no hook for {id}: {:?}",
                log.get()
            );
            h.tick().await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    h.finish().await.unwrap();
    let got = log.get();
    for id in &ids {
        let snap = got.iter().position(|e| *e == ("snapshot", *id)).unwrap();
        let done = got.iter().position(|e| *e == ("committed", *id)).unwrap();
        assert!(snap < done, "{got:?}");
    }
    // Announced once each, in increasing order; never a checkpoint that was not snapshotted.
    let committed: Vec<u64> = got
        .iter()
        .filter(|(w, _)| *w == "committed")
        .map(|(_, id)| *id)
        .collect();
    assert!(committed.windows(2).all(|w| w[0] < w[1]), "{committed:?}");
    for c in &committed {
        assert!(got.contains(&("snapshot", *c)), "{got:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn analysis_stages_can_be_disabled() {
    let h = Harness::builder()
        .selection(StageSelection {
            only: None,
            disabled: vec!["novelty".into(), "cluster".into()],
        })
        .start()
        .await
        .unwrap();
    let plan = h.running().unwrap().plan().to_vec();
    assert!(!plan.iter().any(|s| s == "novelty" || s == "cluster"));
    h.finish().await.unwrap();
}

// ------------------------------------------------------------------------------------------
// Throughput
// ------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn throughput_floor() {
    const N: u64 = 5000;
    let env = support::test_env(14);
    let mut h = Harness::builder()
        .env(env.clone())
        .channel_capacity(4096)
        // The harness's channel does not redeliver what admission defers: room for the whole
        // burst, so that a loaded machine measures slower instead of losing messages.
        .configure(|c| {
            c.in_flight_max = N as usize;
            c.admission.max_queued = N as usize;
            c.admission.per_producer_queue = N as usize;
        })
        .start()
        .await
        .unwrap();
    let decoy = support::decoy_id(&env);
    let sessions: Vec<String> = (0..50).map(|_| support::session_id(&env)).collect();
    let base = support::sample(Dataset::Http);
    let events: Vec<Vec<u8>> = (0..N)
        .map(|i| {
            let sid = &sessions[(i % 50) as usize];
            let ip = format!("198.51.100.{}", i % 50);
            let ev = support::readdress(base.clone(), sid, &ip, &decoy, (i / 10) as i64, i);
            serde_json::to_vec(&ev).unwrap()
        })
        .collect();
    let started = Instant::now();
    for (i, e) in events.into_iter().enumerate() {
        h.send_raw(e, &format!("farm-{}", i % 3)).await.unwrap();
    }
    h.settle().await.unwrap();
    let secs = started.elapsed().as_secs_f64();
    let n = h.stored_events().len() as u64;
    let log = h.finish().await.unwrap();
    let mut other: std::collections::BTreeMap<String, usize> = Default::default();
    for (_, s) in log.all() {
        if !matches!(s, rsh_workers::source::Settlement::Ack) {
            let k = format!("{s:?}");
            *other.entry(k.chars().take(160).collect()).or_default() += 1;
        }
    }
    assert_eq!(n, N, "not acknowledged: {other:#?}");
    let rate = N as f64 / secs;
    eprintln!("throughput: {rate:.0} events/s ({secs:.2} s)");
    // Generous floor: debug build, shared CI machine.
    assert!(rate > 200.0, "{rate:.0} events/s");
}

// ------------------------------------------------------------------------------------------
// Replay
// ------------------------------------------------------------------------------------------

fn replay_services() -> Services {
    let k = rsh_credintel::InMemoryKeyProvider::new();
    k.add_encryption_key(rsh_credintel::KeyId::new("enc-test"), [7u8; 32], true);
    k.add_pepper(rsh_credintel::KeyId::new("pep-test"), [9u8; 32], true);
    Services::new().with(CredentialSources {
        keys: Some(Arc::new(k)),
        ..CredentialSources::default()
    })
}

fn lines(p: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_is_idempotent() {
    use rsh_workers::app::{ReplayArgs, ReplayInput, replay};
    use rsh_workers::config::WorkersConfig;
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.jsonl");
    let samples = support::samples();
    // One event per dataset.
    let count = Dataset::ALL.len();
    assert_eq!(samples.len(), count);
    let mut text = String::new();
    for ev in samples {
        text.push_str(&serde_json::to_string(&ev).unwrap());
        text.push('\n');
    }
    std::fs::write(&input, text).unwrap();
    let events_out = dir.path().join("events.jsonl");
    let derived_out = dir.path().join("derived.jsonl");
    let args = |input: &std::path::Path| ReplayArgs {
        input: ReplayInput::Jsonl(input.to_owned()),
        from: None,
        to: None,
        stages: None,
        events_out: Some(events_out.clone()),
        derived_out: Some(derived_out.clone()),
        publish: false,
        fresh_keys: false,
        max_line: 1 << 20,
    };
    let env = || support::test_env(61) as Arc<dyn Env>;
    let r1 = replay(
        WorkersConfig::default(),
        env(),
        Registry::builtin(),
        replay_services(),
        args(&input),
    )
    .await
    .unwrap();
    assert_eq!(r1.committed, count as u64);
    let (e1, d1) = (lines(&events_out), lines(&derived_out));
    assert_eq!(e1.len(), count);
    assert!(!d1.is_empty());

    // The same range again: nothing new.
    replay(
        WorkersConfig::default(),
        env(),
        Registry::builtin(),
        replay_services(),
        args(&input),
    )
    .await
    .unwrap();
    assert_eq!(lines(&events_out), e1);
    assert_eq!(lines(&derived_out), d1);

    // The event store's own output replayed into itself: keys are reused, nothing new.
    let stored_copy = dir.path().join("stored.jsonl");
    std::fs::copy(&events_out, &stored_copy).unwrap();
    replay(
        WorkersConfig::default(),
        env(),
        Registry::builtin(),
        replay_services(),
        args(&stored_copy),
    )
    .await
    .unwrap();
    assert_eq!(lines(&events_out), e1);
    assert_eq!(lines(&derived_out), d1);

    // Chosen stages only, into other files.
    let only_out = dir.path().join("only.jsonl");
    let mut a = args(&input);
    a.stages = Some(vec!["ingest".into(), "normalise".into()]);
    a.events_out = Some(only_out.clone());
    a.derived_out = Some(dir.path().join("only-derived.jsonl"));
    replay(
        WorkersConfig::default(),
        env(),
        Registry::builtin(),
        replay_services(),
        a,
    )
    .await
    .unwrap();
    let only = lines(&only_out);
    assert_eq!(only.len(), count);
    assert!(only.iter().all(|l| !l.contains("\"visit_id\"")));
    // The credential stage did not run, the commit step still redacted the clear secret.
    assert!(only.iter().all(|l| !l.contains(support::SAMPLE_PASSWORD)));
}
