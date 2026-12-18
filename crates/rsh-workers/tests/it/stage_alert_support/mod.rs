//! Support for the alert stage's tests: fixtures, event builders, record helpers and an
//! injector stage that adds the conclusions of stages these tests do not configure (token
//! trips, credential findings, directory matches, scanner lists, links).
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rsh_base::{CapturedCredential, CapturedSecret, TestEnv};
use rsh_core::event::CredentialAttempt;
use rsh_core::{Dataset, Event, ExposureClass, Severity};
use rsh_workers::annotations::CredentialAnnotation;
use rsh_workers::harness::{Harness, HarnessBuilder};
use rsh_workers::item::{WorkItem, caps};
use rsh_workers::partition::Partition;
use rsh_workers::records::{
    AlertRecord, DerivedRecord, FindingRecord, FindingSubject, LinkRecord, PlacementInfo,
    TokenTripRecord, TripObservation,
};
use rsh_workers::registry::Registry;
use rsh_workers::stage::{
    FailurePolicy, Stage, StageContext, StageError, StageRegistration, StageSpec,
};
use serde_json::{Value, json};

use crate::support;

/// A fixture of the alert stage.
pub fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/stage-alert")
        .join(name)
}

/// `stages.alert` with the illustrative rules and engine settings, plus `extra` (merged at the
/// top level).
pub fn config(extra: Value) -> Value {
    let mut c = json!({
        "rules_file": fixture("illustrative-rules.yaml"),
        "engine_file": fixture("illustrative-engine.yaml"),
    });
    if let (Some(m), Value::Object(e)) = (c.as_object_mut(), extra) {
        m.extend(e);
    }
    c
}

/// The built-in registry plus the injector.
pub fn registry() -> Registry {
    Registry::builtin().with(StageRegistration::simple(INJECT_SPEC, || Inject))
}

/// A harness builder with the injector and `stages.alert = cfg`.
pub fn builder(env: Arc<TestEnv>, cfg: Value) -> HarnessBuilder {
    Harness::builder()
        .env(env)
        .registry(registry())
        .stage_config("alert", cfg)
}

/// `ds`'s sample re-addressed (see `support::readdress`).
pub fn event(ds: Dataset, sid: &str, ip: &str, decoy: &str, secs: i64, n: u64) -> Event {
    support::readdress(support::sample(ds), sid, ip, decoy, secs, n)
}

/// `ev` on an internal (tripwire) decoy.
pub fn internal(mut ev: Event) -> Event {
    ev.decoy_mut().exposure = Some(ExposureClass::Internal);
    ev
}

/// `ev` with injector instructions (see [`Inject`]).
pub fn inject(mut ev: Event, spec: Value) -> Event {
    ev.rshoney.extra.insert("test_inject".into(), spec);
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

/// The alert records among `records`.
pub fn alerts(records: &[(String, DerivedRecord)]) -> Vec<(String, AlertRecord)> {
    records
        .iter()
        .filter_map(|(k, d)| match d {
            DerivedRecord::Alert(a) => Some((k.clone(), a.clone())),
            _ => None,
        })
        .collect()
}

/// The alert records of `rule`.
pub fn of_rule(records: &[(String, DerivedRecord)], rule: &str) -> Vec<(String, AlertRecord)> {
    alerts(records)
        .into_iter()
        .filter(|(_, a)| a.rule == rule)
        .collect()
}

/// The `alert_id: …` reason of a record.
pub fn alert_id(a: &AlertRecord) -> Option<&str> {
    a.reasons.iter().find_map(|r| r.strip_prefix("alert_id: "))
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

/// An alert-stage counter.
pub fn counter(h: &Harness, name: &str) -> u64 {
    h.metrics()
        .map(|m| m.stage_custom.get(&["alert", name]))
        .unwrap_or(0)
}

/// Name of the injector stage.
pub const INJECT: &str = "test_inject";

const INJECT_SPEC: StageSpec = StageSpec {
    name: INJECT,
    description: "test only: adds the pipeline conclusions named in rshoney.test_inject",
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

/// Reads `rshoney.test_inject` of an event and adds what it names, as the stages these tests
/// leave unconfigured would:
///
/// * `"trip": "<honeytoken id>"`: a token trip (enrich);
/// * `"finding": "<kind>"`: a credentials-stage finding;
/// * `"credential": {"directory_class": …, "honey_used": …}`: the credential annotation;
/// * `"research_scanner": true`: the source address is on a research-scanner list;
/// * `"link": {"type", "from", "to", "strength"}`: a link record (cluster).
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
        if let Some(tok) = spec.get("trip").and_then(Value::as_str) {
            item.annotations.token_trips.push(TokenTripRecord {
                kind: "illustrative-api-key".into(),
                class: "api_key".into(),
                role: "secret".into(),
                placement: 7,
                planted: Some(PlacementInfo {
                    honeytoken_id: Some(tok.to_owned()),
                    decoy_id: Some("dcy_planted".into()),
                    ..PlacementInfo::default()
                }),
                observed: TripObservation {
                    decoy_id: decoy.clone(),
                    session_id: sid.clone(),
                    source_ip: ip.clone(),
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
        if let Some(c) = spec.get("credential") {
            let a = item
                .annotations
                .credential
                .get_or_insert_with(|| CredentialAnnotation {
                    record_id: "cred_injected".into(),
                    ..CredentialAnnotation::default()
                });
            a.directory_class = c
                .get("directory_class")
                .and_then(Value::as_str)
                .map(str::to_owned);
            a.honey_used = c
                .get("honey_used")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        }
        if spec.get("research_scanner").and_then(Value::as_bool) == Some(true)
            && let Some(s) = item.annotations.source.as_mut()
        {
            s.context.classes.research_scanner = true;
        }
        if let Some(kind) = spec.get("finding").and_then(Value::as_str) {
            let key = item.key.clone();
            item.derive(
                INJECT,
                DerivedRecord::Finding(FindingRecord {
                    stage: "credentials".into(),
                    kind: kind.to_owned(),
                    severity: Severity::High,
                    detected_at: at,
                    subject: FindingSubject {
                        source_ip: ip.clone(),
                        session_id: sid.clone(),
                        decoy_id: decoy.clone(),
                        event_key: Some(key),
                    },
                    summary: format!("injected {kind}"),
                    detail: Value::Null,
                }),
                false,
            );
        }
        if let Some(l) = spec.get("link") {
            let s = |k: &str| l.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
            item.derive(
                INJECT,
                DerivedRecord::Link(LinkRecord {
                    link_type: s("type"),
                    from: s("from"),
                    to: s("to"),
                    strength: l.get("strength").and_then(Value::as_f64).unwrap_or(0.0),
                    evidence: Vec::new(),
                }),
                false,
            );
        }
        Ok(())
    }
}
