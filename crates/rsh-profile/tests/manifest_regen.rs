//! Regenerates `manifest.yaml` of the illustrative fixture after an edit:
//! `cargo test --test manifest_regen -- --ignored`.

mod common;

use rsh_profile::{LoadOptions, build_manifest, content_digest, manifest_yaml, read_dir_files};

const HEADER: &str = "# UNVERIFIED — not captured from a reference system\n";

#[test]
#[ignore = "writes the fixture; run by hand after editing it"]
fn regenerate_fixture_manifest() {
    let dir = common::fixture_dir();
    // The fixture's measurement is bound to its content: bind it to what the files are now.
    let mut files = read_dir_files(&dir, &LoadOptions::default()).expect("readable");
    let content = content_digest(&files).expect("digest");
    let profile = String::from_utf8(files["profile.yaml"].to_vec()).expect("utf-8");
    let bound: String = profile
        .lines()
        .map(|l| match l.split_once("content_sha256:") {
            Some((indent, _)) => format!("{indent}content_sha256: \"{content}\"\n"),
            None => format!("{l}\n"),
        })
        .collect();
    std::fs::write(dir.join("profile.yaml"), &bound).expect("writable");
    files.insert("profile.yaml".into(), bound.into());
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
