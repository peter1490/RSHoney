#![allow(dead_code)]
//! Shared test helpers.

use std::path::PathBuf;

use rsh_attrib::*;

pub fn fixture(name: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

pub fn fixture_library() -> Library {
    let limits = Limits::default();
    let mut lib = Library::new();
    lib.add_yaml(
        "illustrative-signatures.yaml",
        &fixture("illustrative-signatures.yaml"),
        &limits,
    )
    .unwrap();
    lib.add_yaml(
        "illustrative-tools.yaml",
        &fixture("illustrative-tools.yaml"),
        &limits,
    )
    .unwrap();
    lib
}

pub fn fixture_attributor() -> Attributor {
    Attributor::new(
        fixture_library(),
        TemplateIndex::default(),
        AttributorConfig::default(),
    )
    .unwrap()
}

pub fn attributor_from(yaml: &str) -> Attributor {
    let mut lib = Library::new();
    lib.add_yaml("inline.yaml", yaml, &Limits::default())
        .unwrap_or_else(|e| panic!("{e}"));
    Attributor::new(lib, TemplateIndex::default(), AttributorConfig::default())
        .unwrap_or_else(|e| panic!("{e}"))
}

pub fn http(method: &str, target: &[u8]) -> Observation {
    Observation {
        protocol: "http".into(),
        http: Some(HttpObservation {
            method: method.into(),
            target: target.to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

pub fn with_header(mut obs: Observation, name: &str, value: &[u8]) -> Observation {
    if let Some(h) = obs.http.as_mut() {
        h.headers.push(HttpHeader::new(name, value.to_vec()));
    }
    obs
}

pub fn with_body(mut obs: Observation, body: &[u8]) -> Observation {
    if let Some(h) = obs.http.as_mut() {
        h.body_prefix = body.to_vec();
        h.body_len = Some(body.len() as u64);
    }
    obs
}

pub fn at(mut obs: Observation, ts_ms: u64) -> Observation {
    obs.ts_ms = ts_ms;
    obs
}

/// Identifiers of contributions from signatures (either kind).
pub fn signature_ids(a: &Attribution) -> Vec<String> {
    a.contributions
        .iter()
        .filter(|c| matches!(c.source, SourceKind::Signature | SourceKind::PackSignature))
        .map(|c| c.id.clone())
        .collect()
}

pub fn matched(a: &Attribution, id: &str) -> bool {
    signature_ids(a).iter().any(|x| x == id)
}
