//! Regenerates `manifest.yaml` of the illustrative fixture after an edit:
//! `cargo test --test manifest_regen -- --ignored`.

mod common;

use rsh_profile::{LoadOptions, build_manifest, manifest_yaml, read_dir_files};

const HEADER: &str = "# UNVERIFIED — not captured from a reference system\n";

#[test]
#[ignore = "writes the fixture; run by hand after editing it"]
fn regenerate_fixture_manifest() {
    let dir = common::fixture_dir();
    let files = read_dir_files(&dir, &LoadOptions::default()).expect("readable");
    let yaml = format!("{HEADER}{}", manifest_yaml(&build_manifest(&files)));
    std::fs::write(dir.join("manifest.yaml"), yaml).expect("writable");
}

#[test]
fn fixture_manifest_is_current() {
    let dir = common::fixture_dir();
    let files = read_dir_files(&dir, &LoadOptions::default()).expect("readable");
    let expected = format!("{HEADER}{}", manifest_yaml(&build_manifest(&files)));
    let actual = std::fs::read_to_string(dir.join("manifest.yaml")).unwrap_or_default();
    assert_eq!(
        actual, expected,
        "fixture manifest is stale: cargo test --test manifest_regen -- --ignored"
    );
}
