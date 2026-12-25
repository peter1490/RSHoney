//! The template reader against what nuclei 3.11.1 sends for each construct it expands:
//! helpers, raw request lines and bodies, `path:` requests, payload lists, headers
//! (`fixtures/captured-nuclei-3.11.1-reader`, see its `PROVENANCE.md`).
//!
//! These tests are about what a shape says, not about whether it identifies its template:
//! every target counts as identifying, however short.

use std::collections::BTreeSet;
use std::path::PathBuf;

use rsh_attrib::{
    Attributor, AttributorConfig, Library, Limits, Observation, SourceKind, TemplateConfig,
    TemplateIndexBuilder,
};
use serde_json::Value;

#[path = "common/records.rs"]
mod records;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/captured-nuclei-3.11.1-reader")
}

fn attributor() -> Attributor {
    let templates = dir().join("templates");
    let every_target = TemplateConfig {
        strong_path_literal: 0,
        long_path_literal: 0,
        // Nor is any request a log-in, which only its password identifies (`?q={{...(pw)}}`).
        credential_fields: Vec::new(),
        ..TemplateConfig::default()
    };
    let mut builder = TemplateIndexBuilder::new(every_target, Limits::default());
    builder.set_root(&templates);
    builder.add_dir(&templates).unwrap();
    let (index, report) = builder.build();
    assert_eq!(report.loaded, 10, "{report:?}");
    Attributor::new(Library::new(), index, AttributorConfig::default()).unwrap()
}

fn requests() -> Vec<(String, Observation)> {
    std::fs::read_to_string(dir().join("requests.jsonl"))
        .unwrap()
        .lines()
        .map(|line| {
            let v: Value = serde_json::from_str(line).unwrap();
            let sender = v["template"].as_str().unwrap().to_owned();
            (sender, records::observation(&v).unwrap())
        })
        .collect()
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

/// `rsh-reader-helpers /rsh/h19?q=...`, for the lists of the tests.
fn name(sender: &str, obs: &Observation) -> String {
    let http = obs.http.as_ref().unwrap();
    let target = String::from_utf8_lossy(&http.target);
    let path = target.split('?').next().unwrap_or_default();
    format!("{} {path}", sender.trim_start_matches("rsh-reader-"))
}

#[test]
fn what_nuclei_sends_matches_the_template_that_sent_it() {
    let index = attributor();
    let requests = requests();
    assert_eq!(requests.len(), 128);
    let mut missed = Vec::new();
    for (sender, obs) in &requests {
        let got = labels(&index, obs);
        assert!(
            got.iter().all(|l| l == sender),
            "{}: {got:?}",
            name(sender, obs)
        );
        if got.is_empty() {
            missed.push(name(sender, obs));
        }
    }
    assert_eq!(missed, Vec::<String>::new());
}

/// A helper whose value the reader does not compute is a wildcard, which the request above
/// matches too. With another value of the same place, nothing may match.
#[test]
fn helper_values_are_computed_not_skipped() {
    let index = attributor();
    let mut seen = 0;
    for (sender, mut obs) in requests() {
        if sender != "rsh-reader-helpers" {
            continue;
        }
        let what = name(&sender, &obs);
        let http = obs.http.as_mut().unwrap();
        let value = http.target.windows(3).position(|w| w == b"?q=").unwrap() + 3;
        http.target[value] = if http.target[value] == b'0' {
            b'1'
        } else {
            b'0'
        };
        seen += 1;
        assert_eq!(labels(&index, &obs), BTreeSet::new(), "{what}");
    }
    assert_eq!(seen, 36);
}
