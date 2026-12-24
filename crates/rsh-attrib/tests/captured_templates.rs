//! The template reader and the reverse index against requests nuclei really sent for real
//! templates (`fixtures/captured-nuclei-3.11.1`, see its `PROVENANCE.md`).

use std::collections::BTreeSet;
use std::path::PathBuf;

use rsh_attrib::{
    Attributor, AttributorConfig, HttpHeader, HttpObservation, Library, Limits, Observation,
    SourceKind, TemplateConfig, TemplateIndexBuilder,
};
use serde_json::Value;

#[path = "common/records.rs"]
mod records;

fn dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// An attributor whose only source is the reverse index of the fixture templates.
fn attributor() -> Attributor {
    let templates = dir("captured-nuclei-3.11.1/templates");
    let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    builder.set_root(&templates);
    builder.add_dir(&templates).unwrap();
    let (index, report) = builder.build();
    assert_eq!(report.loaded, 8, "{report:?}");
    Attributor::new(Library::new(), index, AttributorConfig::default()).unwrap()
}

fn labels(attributor: &Attributor, obs: &Observation) -> BTreeSet<String> {
    attributor
        .attribute(obs)
        .contributions
        .into_iter()
        .filter(|c| c.source == SourceKind::ScannerTemplate)
        .map(|c| c.id)
        .collect()
}

/// The request of one line of `requests.jsonl` and the template that sent it.
fn captured(line: &str) -> (String, Observation) {
    let v: Value = serde_json::from_str(line).unwrap();
    let text = |x: &Value| x.as_str().unwrap().to_owned();
    let body = v["body"].as_str().unwrap();
    let http = HttpObservation {
        method: text(&v["method"]),
        target: text(&v["target"]).into_bytes(),
        headers: v["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| HttpHeader::new(text(&h[0]), text(&h[1]).into_bytes()))
            .collect(),
        body_prefix: (0..body.len() / 2)
            .map(|i| u8::from_str_radix(&body[2 * i..2 * i + 2], 16).unwrap())
            .collect(),
        ..HttpObservation::default()
    };
    let obs = Observation {
        protocol: "http".into(),
        http: Some(http),
        ..Observation::default()
    };
    (text(&v["template"]), obs)
}

#[test]
fn captured_requests_are_labelled_with_the_template_that_sent_them() {
    let index = attributor();
    let requests = std::fs::read_to_string(dir("captured-nuclei-3.11.1/requests.jsonl")).unwrap();
    let mut seen = 0;
    let mut missed = Vec::new();
    for line in requests.lines() {
        let (sender, obs) = captured(line);
        let got = labels(&index, &obs);
        seen += 1;
        // Never another template's label.
        assert!(got.iter().all(|l| *l == sender), "{sender}: {got:?}");
        if got.is_empty() {
            let http = obs.http.unwrap();
            missed.push(format!(
                "{sender} {} {}",
                http.method,
                String::from_utf8_lossy(&http.target)
            ));
        }
    }
    assert_eq!(seen, 15);
    // Which requests stay unlabelled is part of what the reader can and cannot do.
    assert_eq!(missed, Vec::<String>::new());
}

#[test]
fn requests_of_other_clients_get_no_label() {
    let index = attributor();
    let mut seen = 0;
    for run in [
        "chromium-a",
        "chromium-ua",
        "curl-a",
        "curl-b",
        "firefox-a",
        "go-a",
        "requests-a",
        "requests-b",
        "wget-a",
    ] {
        let path = dir("captured-tools").join(format!("{run}.jsonl"));
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let record = serde_json::from_str(line).unwrap();
            let obs = records::observation(&record).unwrap();
            if obs.http.is_some() {
                seen += 1;
                assert_eq!(labels(&index, &obs), BTreeSet::new(), "{run}: {line}");
            }
        }
    }
    assert!(seen > 20, "{seen}");
}
