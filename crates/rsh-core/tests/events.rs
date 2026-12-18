//! Event model: typed payloads, JSON round trips, schema conformance, flat projection, secrets.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret, TestEnv};
use rsh_core::event::*;
use rsh_core::ports::memory::MemorySecretBox;
use rsh_core::schema::event_schema;
use rsh_core::{Dataset, Timestamp};
use serde_json::Value;

use common::*;

fn validator() -> jsonschema::Validator {
    jsonschema::validator_for(&event_schema()).expect("generated schema compiles")
}

fn assert_valid(v: &jsonschema::Validator, doc: &Value) {
    let errors: Vec<String> = v
        .iter_errors(doc)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{errors:#?}\n{doc:#}");
}

#[test]
fn one_sample_per_dataset() {
    let datasets: BTreeSet<Dataset> = sample_events().iter().map(Event::dataset).collect();
    assert_eq!(datasets.len(), Dataset::ALL.len());
}

#[test]
fn payload_round_trips_through_the_event() {
    let env = TestEnv::default();
    for p in payloads(&env) {
        let e = Event::from_payload(ts(), p.clone());
        assert_eq!(e.dataset(), p.dataset());
        assert_eq!(e.payload().as_ref(), Some(&p), "{}", p.dataset());
    }
}

#[test]
fn json_round_trip_is_lossless_for_every_dataset() {
    for e in sample_events() {
        let json = e.to_json_string();
        let back = Event::from_json_slice(json.as_bytes(), &EventLimits::default()).unwrap();
        assert_eq!(back, e, "{}", e.dataset());
        assert_eq!(back.to_json_value(), e.to_json_value());
    }
}

#[test]
fn samples_validate_cleanly() {
    for e in sample_events() {
        let issues = e.validate();
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Error)
            .collect();
        assert!(errors.is_empty(), "{}: {errors:#?}", e.dataset());
    }
}

#[test]
fn every_sample_conforms_to_the_generated_schema() {
    let v = validator();
    for e in sample_events() {
        assert_valid(&v, &e.to_json_value());
    }
}

#[test]
fn every_secret_form_conforms_to_the_schema() {
    let v = validator();
    let secrets = [
        CapturedSecret::None,
        CapturedSecret::Plaintext {
            password: "x".into(),
        },
        CapturedSecret::PlaintextBytes {
            password: vec![0xff, 0x00],
        },
        CapturedSecret::ChallengeResponse {
            scheme: "ntlmv2".into(),
            challenge: vec![1, 2, 3],
            response: vec![4, 5],
            crackable: Some("admin::CORP:0102:0405".into()),
        },
        CapturedSecret::ChallengeResponse {
            scheme: "mysql_native_password".into(),
            challenge: vec![],
            response: vec![],
            crackable: None,
        },
        CapturedSecret::Hash {
            scheme: "md5".into(),
            value: "00".into(),
        },
        CapturedSecret::PublicKey {
            algorithm: "ssh-ed25519".into(),
            fingerprint_sha256: "SHA256:abc".into(),
            blob: vec![0; 4],
        },
    ];
    for secret in secrets {
        let cred = CapturedCredential {
            secret,
            ..captured_password()
        };
        let attempt = CredentialAttempt::from_captured("ssh", &cred, None);
        assert_eq!(attempt.to_captured().as_ref(), Some(&cred));
        let e = with_common(
            Event::from_payload(ts(), Payload::Credential(attempt)),
            &TestEnv::default(),
        );
        assert_valid(&v, &e.to_json_value());
        let back = Event::from_json_value(e.to_json_value()).unwrap();
        assert_eq!(back, e);
    }
}

#[test]
fn schema_rejects_what_the_model_rejects() {
    let v = validator();
    let mut doc = sample_events()[0].to_json_value();
    doc["rshoney"]["response"]["fidelity"] = "approximate".into();
    assert!(!v.is_valid(&doc));
    assert!(Event::from_json_value(doc).is_err());

    let mut doc = sample_events()[0].to_json_value();
    doc["event"]["dataset"] = "rshoney.unknown".into();
    assert!(!v.is_valid(&doc));
    match Event::from_json_value(doc) {
        Err(EventError::Json { path, .. }) => assert_eq!(path, "event.dataset"),
        other => panic!("expected a path error, got {other:?}"),
    }

    let mut doc = sample_events()[0].to_json_value();
    doc.as_object_mut().unwrap().remove("rshoney");
    assert!(!v.is_valid(&doc));
    assert!(Event::from_json_value(doc).is_err());
}

#[test]
fn derived_classification() {
    let events = sample_events();
    let by = |d: Dataset| events.iter().find(|e| e.dataset() == d).unwrap();
    let cred = by(Dataset::Credential);
    assert_eq!(cred.event.outcome, Some(EventOutcome::Success));
    assert_eq!(cred.user.as_ref().unwrap().name.as_deref(), Some("admin"));
    assert_eq!(
        cred.network.as_ref().unwrap().protocol.as_deref(),
        Some("ssh")
    );
    let conn = by(Dataset::Connection);
    assert_eq!(
        conn.event.event_type,
        Some(vec![EventType::Connection, EventType::End])
    );
    assert_eq!(conn.source.as_ref().unwrap().bytes, Some(1200));
    let out = by(Dataset::Outbound);
    assert_eq!(out.destination.as_ref().unwrap().port, Some(4444));
    assert!(
        out.event
            .event_type
            .as_ref()
            .unwrap()
            .contains(&EventType::Denied)
    );
    let tok = by(Dataset::Honeytoken);
    assert_eq!(tok.event.kind, Some(EventKind::Alert));
    let line = by(Dataset::Line);
    assert!(
        line.event
            .category
            .as_ref()
            .unwrap()
            .contains(&EventCategory::Email)
    );
}

#[test]
fn validate_flags_bad_values() {
    let mut e = sample_events().remove(2);
    e.rshoney.novelty = Some(1.5);
    e.rshoney.actor.as_mut().unwrap().confidence = Some(f64::NAN);
    e.decoy_mut().profile = Some("no-version".into());
    e.attribution_mut().technique = Some(vec!["Initial Access".into()]);
    e.http = None;
    let issues = e.validate();
    let paths: Vec<(&str, IssueSeverity)> = issues
        .iter()
        .map(|i| (i.path.as_str(), i.severity))
        .collect();
    assert!(paths.contains(&("http", IssueSeverity::Error)), "{paths:?}");
    assert!(paths.contains(&("rshoney.novelty", IssueSeverity::Error)));
    assert!(paths.contains(&("rshoney.actor.confidence", IssueSeverity::Error)));
    assert!(paths.contains(&("rshoney.decoy.profile", IssueSeverity::Error)));
    assert!(paths.contains(&("rshoney.attribution.technique", IssueSeverity::Warning)));
}

#[test]
fn flat_row_matches_the_column_list() {
    let cols: Vec<&Column> = columns().collect();
    let names: BTreeSet<&str> = cols.iter().map(|c| c.name).collect();
    assert_eq!(names.len(), cols.len(), "column names are unique");
    assert_eq!(cols.last().unwrap().name, "event_json");
    for e in sample_events() {
        let row = e.to_flat_row();
        assert_eq!(row.0.len(), cols.len());
        for ((name, value), col) in row.0.iter().zip(&cols) {
            assert_eq!(*name, col.name);
            assert!(
                value.fits(col),
                "{}: {value:?} does not fit {:?}",
                col.name,
                col.ty
            );
        }
        // The JSON column is lossless.
        let Some(FlatValue::String(json)) = row.get("event_json") else {
            panic!("event_json missing");
        };
        let back = Event::from_json_slice(json.as_bytes(), &EventLimits::default()).unwrap();
        if !e.has_clear_secret() {
            assert_eq!(back, e);
        }
    }
}

#[test]
fn flat_row_values() {
    let events = sample_events();
    let http = events
        .iter()
        .find(|e| e.dataset() == Dataset::Http)
        .unwrap();
    let row = http.to_flat_row();
    assert_eq!(
        row.get("event_dataset"),
        Some(&FlatValue::String("rshoney.http".into()))
    );
    assert_eq!(
        row.get("http_response_status_code"),
        Some(&FlatValue::UInt(200))
    );
    assert_eq!(
        row.get("source_ip"),
        Some(&FlatValue::String("203.0.113.57".into()))
    );
    assert_eq!(
        row.get("rshoney_attribution_vuln"),
        Some(&FlatValue::StringArray(vec!["CVE-2024-21762".into()]))
    );
    assert_eq!(
        row.get("rshoney_attribution_stage"),
        Some(&FlatValue::String("trigger".into()))
    );
    assert_eq!(row.get("rshoney_attribution_tool"), Some(&FlatValue::Null));
    assert_eq!(
        row.get("rshoney_actor_confidence"),
        Some(&FlatValue::Float(0.82))
    );
    assert_eq!(row.get("timestamp"), Some(&FlatValue::Timestamp(ts())));
    assert_eq!(row.get("dns_question_name"), Some(&FlatValue::Null));
    assert_eq!(row.get("related_ip"), Some(&FlatValue::StringArray(vec![])));
}

#[test]
fn flat_row_never_carries_a_clear_secret() {
    let events = sample_events();
    let cred = events
        .iter()
        .find(|e| e.dataset() == Dataset::Credential)
        .unwrap();
    assert!(cred.has_clear_secret());
    let row = cred.to_flat_row();
    for (name, value) in &row.0 {
        let text = format!("{value:?}");
        assert!(!text.contains("Northwind2023!"), "secret leaked in {name}");
    }
    let Some(FlatValue::String(json)) = row.get("event_json") else {
        panic!()
    };
    let back = Event::from_json_slice(json.as_bytes(), &EventLimits::default()).unwrap();
    assert_eq!(
        back.rshoney.credential.unwrap().secret,
        Some(SecretField::Redacted)
    );
}

#[tokio::test]
async fn sealing_hides_the_secret_and_keeps_it_recoverable() {
    let env = Arc::new(TestEnv::default());
    let sb = MemorySecretBox::new([7; 32], "test-key-1", env.clone());
    let mut events = sample_events();
    let mut cred = events
        .drain(..)
        .find(|e| e.dataset() == Dataset::Credential)
        .unwrap();
    assert!(cred.seal_secrets(&sb).await.unwrap());
    assert!(!cred.has_clear_secret());
    assert!(
        !cred.seal_secrets(&sb).await.unwrap(),
        "sealing twice is a no-op"
    );
    let json = cred.to_json_string();
    assert!(!json.contains("Northwind2023!"));
    let detail = cred.rshoney.credential.as_ref().unwrap();
    let hash = detail.secret_hash.clone().unwrap();
    assert_eq!(hash.len(), 64);
    assert!(matches!(detail.secret, Some(SecretField::Sealed(_))));
    // Same password, same keyed hash: analysts can match without the clear text.
    let mut other = Event::from_payload(
        ts(),
        Payload::Credential(CredentialAttempt::from_captured(
            "smb",
            &captured_password(),
            None,
        )),
    );
    other.seal_secrets(&sb).await.unwrap();
    assert_eq!(
        other
            .rshoney
            .credential
            .as_ref()
            .unwrap()
            .secret_hash
            .as_deref(),
        Some(hash.as_str())
    );
    // Recoverable by the holder of the key.
    let secret = detail.open_secret(&sb).await.unwrap().unwrap();
    assert_eq!(
        secret,
        CapturedSecret::Plaintext {
            password: "Northwind2023!".into()
        }
    );
    // Not by another key.
    let other_box = MemorySecretBox::new([8; 32], "test-key-1", env);
    assert!(detail.open_secret(&other_box).await.is_err());
    // The sealed event still round-trips and conforms to the schema.
    let back = Event::from_json_slice(json.as_bytes(), &EventLimits::default()).unwrap();
    assert_eq!(back, cred);
    assert_valid(&validator(), &cred.to_json_value());
}

#[test]
fn credential_decisions_map_to_results() {
    let rejected =
        CredentialAttempt::from_captured("smtp", &captured_password(), Some(&AuthDecision::Reject));
    assert_eq!(rejected.credential.result, Some(AuthResult::Rejected));
    let e = Event::from_payload(ts(), Payload::Credential(rejected));
    assert_eq!(e.event.outcome, Some(EventOutcome::Failure));
    let unknown = CredentialAttempt::from_captured("smtp", &captured_password(), None);
    assert_eq!(unknown.credential.result, None);
}

#[test]
fn size_limit_is_enforced() {
    let json = sample_events()[0].to_json_string();
    let err = Event::from_json_slice(json.as_bytes(), &EventLimits { max_json_bytes: 10 });
    assert!(matches!(err, Err(EventError::TooLarge { .. })));
    assert!(Event::from_json_slice(b"{} trailing", &EventLimits::default()).is_err());
}

#[test]
fn set_payload_switches_dataset_and_keeps_identity() {
    let mut e = sample_events().remove(0);
    e.event.id = Some("evt-1".into());
    let env = TestEnv::default();
    let anomaly = payloads(&env)
        .into_iter()
        .find(|p| p.dataset() == Dataset::Anomaly)
        .unwrap();
    e.set_payload(anomaly);
    assert_eq!(e.dataset(), Dataset::Anomaly);
    assert_eq!(e.event.id.as_deref(), Some("evt-1"));
    assert!(e.payload().is_some());
    let t = Timestamp::parse("2026-12-14T03:12:44.218Z").unwrap();
    assert_eq!(e.timestamp, t);
}
