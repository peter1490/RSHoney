//! Support for the cluster stage's tests: fixtures, event builders, record helpers and an
//! injector stage that adds client fingerprints and honeytoken trips (which the enrich stage
//! computes only from material these tests do not have: raw handshakes, a honeytoken keyring).
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rsh_base::{CapturedCredential, CapturedSecret, TestEnv};
use rsh_core::event::{CredentialAttempt, HoneytokenAction};
use rsh_core::{Dataset, Event};
use rsh_credintel::{InMemoryKeyProvider, KeyId, KeyProvider};
use rsh_workers::harness::{Harness, HarnessBuilder};
use rsh_workers::item::{WorkItem, caps};
use rsh_workers::partition::Partition;
use rsh_workers::records::{
    DerivedRecord, FindingRecord, LinkRecord, PlacementInfo, TokenTripRecord, TripObservation,
};
use rsh_workers::registry::Registry;
use rsh_workers::stage::{
    FailurePolicy, Services, Stage, StageContext, StageError, StageRegistration, StageSpec,
};
use rsh_workers::stages::credentials::CredentialSources;
use serde_json::{Value, json};

use crate::support;

/// The engine handle the stage shares through `Services`.
pub type Handle = Arc<parking_lot::Mutex<Option<rsh_cluster::Clusterer>>>;

/// A fixture of the cluster stage.
pub fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/stage-cluster")
        .join(name)
}

/// `stages.cluster` with the illustrative descriptor, plus `extra` (top-level keys).
pub fn config(extra: Value) -> Value {
    let mut c = json!({ "descriptor_file": fixture("illustrative-descriptor.yaml") });
    if let (Some(m), Value::Object(e)) = (c.as_object_mut(), extra) {
        m.extend(e);
    }
    c
}

/// Fixed credential keys (so that keyed hashes are equal across restarts).
pub fn fixed_keys() -> Arc<dyn KeyProvider> {
    let k = InMemoryKeyProvider::new();
    k.add_encryption_key(KeyId::new("enc-test"), [7u8; 32], true);
    k.add_pepper(KeyId::new("pep-test"), [9u8; 32], true);
    Arc::new(k)
}

/// Services: fixed credential keys and the engine handle.
pub fn services(handle: &Handle) -> Services {
    Services::new()
        .with(CredentialSources {
            keys: Some(fixed_keys()),
            ..CredentialSources::default()
        })
        .with(handle.clone())
}

/// The built-in registry plus the injector.
pub fn registry() -> Registry {
    Registry::builtin().with(StageRegistration::simple(INJECT_SPEC, || Inject))
}

/// A harness builder with the injector, `handle` and `stages.cluster = cfg`.
pub fn builder(env: Arc<TestEnv>, cfg: Value, handle: &Handle) -> HarnessBuilder {
    Harness::builder()
        .env(env)
        .registry(registry())
        .services(services(handle))
        .stage_config("cluster", cfg)
}

/// `ds`'s sample re-addressed (see `support::readdress`).
pub fn event(ds: Dataset, sid: &str, ip: &str, decoy: &str, secs: i64, n: u64) -> Event {
    support::readdress(support::sample(ds), sid, ip, decoy, secs, n)
}

/// `ev` with injector instructions (see [`Inject`]).
pub fn inject(mut ev: Event, spec: Value) -> Event {
    ev.rshoney.extra.insert("test_inject".into(), spec);
    ev
}

/// A fresh, valid honeytoken identifier (`tok_…`; ingest rejects others).
pub fn token(env: &TestEnv) -> String {
    rsh_core::ids::HoneytokenId::generate(env).to_string()
}

/// A honeytoken handed to session `sid`.
pub fn emitted(token: &str, sid: &str, ip: &str, decoy: &str, secs: i64, n: u64) -> Event {
    let mut ev = event(Dataset::Honeytoken, sid, ip, decoy, secs, n);
    if let Some(h) = ev.rshoney.honeytoken.as_mut() {
        h.id = Some(token.to_owned());
        h.action = Some(HoneytokenAction::Emitted);
        h.observed_on = None;
    }
    ev
}

/// A password attempt.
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

/// Link records among `records`.
pub fn links(records: &[(String, DerivedRecord)]) -> Vec<(String, LinkRecord)> {
    records
        .iter()
        .filter_map(|(k, d)| match d {
            DerivedRecord::Link(l) => Some((k.clone(), l.clone())),
            _ => None,
        })
        .collect()
}

/// The link between two sessions, either way round.
pub fn link_between(
    records: &[(String, DerivedRecord)],
    a: &str,
    b: &str,
) -> Option<(String, LinkRecord)> {
    let (a, b) = (format!("session:{a}"), format!("session:{b}"));
    links(records)
        .into_iter()
        .find(|(_, l)| (l.from == a && l.to == b) || (l.from == b && l.to == a))
}

/// Findings raised by the cluster stage.
pub fn findings(records: &[(String, DerivedRecord)]) -> Vec<(String, FindingRecord)> {
    records
        .iter()
        .filter_map(|(k, d)| match d {
            DerivedRecord::Finding(f) if f.stage == "cluster" => Some((k.clone(), f.clone())),
            _ => None,
        })
        .collect()
}

/// Waits (up to 10 s) until `f` holds.
pub async fn wait_until(mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    f()
}

/// A cluster-stage counter.
pub fn counter(h: &Harness, name: &str) -> u64 {
    h.metrics()
        .map(|m| m.stage_custom.get(&["cluster", name]))
        .unwrap_or(0)
}

/// The cluster stage's lane snapshot in the latest checkpoint (bytes).
pub async fn snapshot(h: &Harness) -> Vec<u8> {
    use rsh_workers::state::StateBackend;
    h.state_backend()
        .load_latest()
        .await
        .ok()
        .flatten()
        .and_then(|c| c.stage_state("cluster", 0).map(|s| s.data.clone()))
        .unwrap_or_default()
}

/// Name of the injector stage.
pub const INJECT: &str = "test_inject";

const INJECT_SPEC: StageSpec = StageSpec {
    name: INJECT,
    description: "test only: adds the fingerprints and token trips named in rshoney.test_inject",
    needs: &[caps::EVENT],
    produces: &[],
    after: &["credentials"],
    before: &["sessionise"],
    partition: Partition::Any,
    budget: Duration::from_secs(1),
    on_failure: FailurePolicy::SKIP,
    sees_carriers: false,
    placeholder: false,
};

/// Reads `rshoney.test_inject` and adds:
///
/// * `"fingerprints": [["ja3", "<value>"], …]`: client fingerprints (enrich);
/// * `"trip": {"token": "<id>", "planted_session": "<sid>"}`: a honeytoken trip (enrich),
///   `planted_session` optional.
#[derive(Clone, Copy)]
pub struct Inject;

#[async_trait]
impl Stage for Inject {
    async fn process(
        &mut self,
        item: &mut WorkItem,
        _cx: &mut StageContext<'_>,
    ) -> Result<(), StageError> {
        let Some(ev) = item.event.as_ref() else {
            return Ok(());
        };
        let Some(spec) = ev.rshoney.extra.get("test_inject").cloned() else {
            return Ok(());
        };
        let at = ev.timestamp;
        let ip = ev.source.as_ref().and_then(|s| s.ip).map(|i| i.to_string());
        let sid = ev.rshoney.session.as_ref().and_then(|s| s.id.clone());
        let decoy = ev.rshoney.decoy.as_ref().and_then(|d| d.id.clone());
        for f in spec
            .get("fingerprints")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let fp = json!({
                "kind": f.get(0).cloned().unwrap_or(Value::Null),
                "value": f.get(1).cloned().unwrap_or(Value::Null),
                "raw_string": null,
                "details": {},
            });
            if let Ok(fp) = serde_json::from_value::<rsh_fingerprint::Fingerprint>(fp) {
                item.annotations.fingerprints.push(fp);
            }
        }
        if let Some(t) = spec.get("trip") {
            let s = |k: &str| t.get(k).and_then(Value::as_str).map(str::to_owned);
            item.annotations.token_trips.push(TokenTripRecord {
                kind: "illustrative-api-key".into(),
                class: "api_key".into(),
                role: "secret".into(),
                placement: 3,
                planted: Some(PlacementInfo {
                    honeytoken_id: s("token"),
                    session_id: s("planted_session"),
                    ..PlacementInfo::default()
                }),
                observed: TripObservation {
                    decoy_id: decoy,
                    session_id: sid,
                    source_ip: ip,
                    event_key: item.key.clone(),
                    field: "url.original".into(),
                    at,
                },
                offset: 0,
                length: 20,
                transformations: Vec::new(),
                context: String::new(),
                method: "mac".into(),
                key_standing: Some("active".into()),
            });
        }
        Ok(())
    }
}
