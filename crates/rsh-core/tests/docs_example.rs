//! The illustrative event of docs/06 §2 must deserialise and reserialise to an equal JSON value.

use rsh_core::event::{Event, EventLimits, IssueSeverity, Payload};
use rsh_core::{Dataset, Fidelity, ResponseSource};
use serde_json::Value;

// UNVERIFIED — not captured from a reference system. Copied verbatim from docs/06 §2 (it is an
// illustrative document: identifiers and digests are elided with `…`).
const DOCS_06_EXAMPLE: &str = r#"{
  "@timestamp": "2026-12-14T03:12:44.218Z",
  "event": { "dataset": "rshoney.http", "category": ["network", "web"], "kind": "event" },
  "source": {
    "ip": "203.0.113.57", "port": 51844,
    "as": { "number": 64500, "organization": { "name": "Example Hosting" } },
    "geo": { "country_iso_code": "NL" }
  },
  "destination": { "ip": "198.51.100.20", "port": 443 },
  "network": { "transport": "tcp", "protocol": "http" },
  "tls": { "client": { "ja3": "…", "ja4": "…" }, "server": { "ja3s": "…" } },
  "http": { "request": { "method": "POST" }, "response": { "status_code": 200 } },
  "url": { "path": "/remote/hostcheck_validate" },
  "rshoney": {
    "decoy":   { "id": "dcy_7Q2…", "persona": "fw-edge-02", "profile": "fortinet-fortigate@7.2.4" },
    "session": { "id": "ses_9KD…" },
    "actor":   { "id": "act_41F…", "confidence": 0.82 },
    "response": { "source": "replica", "fidelity": "exact" },
    "attribution": {
      "vuln": ["CVE-2024-21762"], "stage": "trigger",
      "technique": ["T1190"], "tool": null, "confidence": 0.95
    },
    "novelty": 0.07,
    "capture": { "pcap": "obj://captures/ses_9KD…", "request_body_sha256": "…" }
  }
}"#;

fn round_trip(text: &str) -> (Event, Value, Value) {
    let original: Value = serde_json::from_str(text).expect("example is JSON");
    let event = Event::from_json_slice(text.as_bytes(), &EventLimits::default())
        .expect("example deserialises");
    let back = event.to_json_value();
    (event, original, back)
}

#[test]
fn docs_example_round_trips_to_an_equal_value() {
    let (event, original, back) = round_trip(DOCS_06_EXAMPLE);
    assert_eq!(original, back);
    // And the typed view reads what the document says.
    assert_eq!(event.dataset(), Dataset::Http);
    let Some(Payload::Http(h)) = event.payload() else {
        panic!("expected an HTTP payload");
    };
    assert_eq!(
        h.http.request.and_then(|r| r.method).as_deref(),
        Some("POST")
    );
    assert_eq!(
        h.url.and_then(|u| u.path).as_deref(),
        Some("/remote/hostcheck_validate")
    );
    let resp = event.rshoney.response.as_ref().unwrap();
    assert_eq!(resp.source, Some(ResponseSource::Replica));
    assert_eq!(resp.fidelity, Some(Fidelity::Exact));
    let attribution = event.rshoney.attribution.as_ref().unwrap();
    // `"tool": null` means "evaluated, nothing found" and is kept as such.
    assert_eq!(attribution.tool, Some(None));
    assert_eq!(attribution.source_class, None);
}

#[test]
fn docs_example_placeholders_are_reported_by_validate() {
    let (event, _, _) = round_trip(DOCS_06_EXAMPLE);
    let issues = event.validate();
    let errors: Vec<&str> = issues
        .iter()
        .filter(|i| i.severity == IssueSeverity::Error)
        .map(|i| i.path.as_str())
        .collect();
    assert_eq!(
        errors,
        [
            "rshoney.decoy.id",
            "rshoney.session.id",
            "rshoney.actor.id",
            "rshoney.capture.request_body_sha256"
        ]
    );
}

/// Extracts the first ```json block under "## 2. Event schema" of docs/06, if the plan is
/// present in this checkout.
fn example_from_docs() -> Option<String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/06-data-pipeline-and-intelligence.md"
    );
    let doc = std::fs::read_to_string(path).ok()?;
    let section = doc.split("## 2. Event schema").nth(1)?;
    let block = section.split("```json").nth(1)?;
    Some(block.split("```").next()?.to_owned())
}

#[test]
fn the_example_in_the_plan_itself_round_trips() {
    let Some(text) = example_from_docs() else {
        eprintln!("docs/06 not found; skipping");
        return;
    };
    let (_, original, back) = round_trip(&text);
    assert_eq!(original, back);
}

#[test]
fn unknown_fields_survive_at_every_level() {
    let mut doc: Value = serde_json::from_str(DOCS_06_EXAMPLE).unwrap();
    doc["observer"] = serde_json::json!({ "type": "honeypot", "vendor": "RSHoney" });
    doc["event"]["provider"] = "farm-eu-1".into();
    doc["source"]["geo"]["city_name_local"] = "Amsterdam".into();
    doc["tls"]["client"]["ja4_future"] = serde_json::json!(["x", 1, null]);
    doc["rshoney"]["future_block"] = serde_json::json!({ "a": { "b": [1.5, true] } });
    doc["rshoney"]["attribution"]["kill_chain"] = "delivery".into();
    doc["rshoney"]["decoy"]["region"] = "eu-west".into();
    let text = serde_json::to_string(&doc).unwrap();
    let (event, original, back) = round_trip(&text);
    assert_eq!(original, back);
    assert!(event.extra.contains_key("observer"));
    assert!(event.rshoney.extra.contains_key("future_block"));
}
