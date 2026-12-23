//! The fidelity gate of a bundle on disk: recording a measurement binds it to the content, a
//! check that did not run is never a pass, and `require_gate_pass` refuses it.

mod common;

use std::path::Path;

use common::*;
use rsh_profile::{
    Bundle, BundleError, CheckRecord, CheckState, GateCheck, GateMeasurement, GatePolicy,
    GateRecorded, GateStatus, LoadOptions, MeasuredCorpus, MeasuredTlsPersona, content_digest,
    read_dir_files, record_gate, write_manifest,
};
use sha2::Digest as _;

fn copy_fixture(to: &Path) {
    for (path, bytes) in fixture_files() {
        if path == "manifest.yaml" {
            continue;
        }
        let p = to.join(&path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, &bytes).unwrap();
    }
    write_manifest(to).unwrap();
}

fn record(state: CheckState, value: Option<f64>) -> CheckRecord {
    CheckRecord {
        state,
        value,
        detail: "test".into(),
    }
}

/// Bytes passed over ten probes; the other checks as given.
fn measurement(others: CheckState) -> GateMeasurement {
    let mut checks = indexmap::IndexMap::new();
    checks.insert(GateCheck::Bytes, record(CheckState::Passed, Some(1.0)));
    for c in GateCheck::ALL {
        if c == GateCheck::Bytes {
            continue;
        }
        let value = match c {
            _ if others != CheckState::Passed => None,
            GateCheck::Tools | GateCheck::Generalisation => Some(1.0),
            GateCheck::Detectors | GateCheck::Consistency => Some(0.0),
            _ => None,
        };
        checks.insert(c, record(others, value));
    }
    GateMeasurement {
        at: "2026-12-22T10:00:00Z".into(),
        by: "rsh-lab 0.1.0".into(),
        content_sha256: String::new(),
        references: Vec::new(),
        tls_personas: vec![MeasuredTlsPersona {
            name: "illustrative/1".into(),
            sha256: "b".repeat(64),
        }],
        corpus: vec![MeasuredCorpus {
            set: "illustrative".into(),
            version: 1,
            sha256: "a".repeat(64),
            probes: 10,
            replayed: 10,
            passed: 10,
            repetitions: 5,
        }],
        held_out: vec![MeasuredCorpus {
            set: "illustrative-held-out".into(),
            version: 1,
            sha256: "b".repeat(64),
            probes: 4,
            replayed: 4,
            passed: 4,
            repetitions: 5,
        }],
        checks,
        not_measured: Vec::new(),
    }
}

fn strict() -> LoadOptions {
    LoadOptions {
        require_gate_pass: true,
        ..LoadOptions::default()
    }
}

fn load(dir: &Path, opts: &LoadOptions) -> Result<Bundle, String> {
    Bundle::load_dir(dir, opts).map_err(|e| e.to_string())
}

/// Records `m` as taken over what the bundle holds now.
fn measured_now(dir: &Path, mut m: GateMeasurement) -> Result<GateRecorded, BundleError> {
    let files = read_dir_files(dir, &LoadOptions::default()).unwrap();
    m.content_sha256 = content_digest(&files).unwrap();
    record_gate(dir, m)
}

/// Edits one file of the bundle and regenerates the manifest, as a later change would.
fn edit(dir: &Path, path: &str, f: impl FnOnce(String) -> String) {
    let p = dir.join(path);
    let text = std::fs::read_to_string(&p).unwrap();
    let new = f(text.clone());
    assert_ne!(new, text, "{path} unchanged");
    std::fs::write(p, new).unwrap();
    write_manifest(dir).unwrap();
}

#[test]
fn recording_binds_the_measurement_and_keeps_the_bundle_loadable() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    copy_fixture(dir);
    let before = load(dir, &LoadOptions::default()).unwrap();
    let out = measured_now(dir, measurement(CheckState::Passed)).unwrap();
    assert!(!out.signature_removed);
    let after = load(dir, &strict()).unwrap();
    // The new manifest is the new identity; the content the measurement covers is unchanged.
    assert_eq!(after.digest(), out.digest);
    assert_ne!(after.digest(), before.digest());
    assert_eq!(after.content_sha256(), out.content_sha256);
    assert_eq!(after.content_sha256(), before.content_sha256());
    let files = read_dir_files(dir, &LoadOptions::default()).unwrap();
    assert_eq!(content_digest(&files).unwrap(), out.content_sha256);
    assert_eq!(after.gate_status(), GateStatus::Passed);
    let r = after.gate_verdict(&GatePolicy::default());
    assert!(r.passed(), "{:?}", r.reasons());
    assert_eq!(r.measured_at.as_deref(), Some("2026-12-22T10:00:00Z"));
    // What a host compares its own TLS personas with.
    assert_eq!(r.tls_personas, measurement(CheckState::Passed).tls_personas);
}

#[test]
fn a_check_that_did_not_run_fails_the_strict_load_and_the_release_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    copy_fixture(dir);
    // The fixture requires neither fingerprints nor timing: make it require timing.
    edit(dir, "profile.yaml", |p| {
        p.replacen(
            "detector_hits: 0\n",
            "detector_hits: 0\n  timing_test: true\n",
            1,
        )
    });
    let mut m = measurement(CheckState::Passed);
    m.checks
        .insert(GateCheck::Timing, record(CheckState::NotMeasured, None));
    measured_now(dir, m).unwrap();
    let b = load(dir, &LoadOptions::default()).unwrap();
    assert_eq!(b.gate_status(), GateStatus::NotMeasured);
    let e = load(dir, &strict()).unwrap_err();
    assert!(e.contains("fidelity gate not passed"), "{e}");
    assert!(e.contains("timing: not measured"), "{e}");
    let r = b.gate_verdict(&GatePolicy::default());
    assert_eq!(r.status, GateStatus::NotMeasured);
    assert_eq!(r.required_in(CheckState::NotMeasured), [GateCheck::Timing]);
    let bytes_only = b.gate_verdict(&GatePolicy::requiring([GateCheck::Bytes]));
    assert!(bytes_only.passed(), "{:?}", bytes_only.reasons());
}

#[test]
fn editing_what_was_measured_voids_the_measurement() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    copy_fixture(dir);
    measured_now(dir, measurement(CheckState::Passed)).unwrap();
    let stale = |dir: &Path| {
        let b = load(dir, &LoadOptions::default()).unwrap();
        let r = b.gate_verdict(&GatePolicy::requiring([GateCheck::Bytes]));
        assert_eq!(r.status, GateStatus::NotMeasured, "{:?}", r.reasons());
        assert!(r.checks.iter().all(|c| c.reason.contains("other content")));
        // The personas of a measurement that does not apply are not reported.
        assert!(r.tls_personas.is_empty());
        assert!(load(dir, &strict()).is_err());
    };
    // A blank line in a route file is a different file.
    edit(dir, "routes/framework.yaml", |t| format!("{t}\n# edited\n"));
    stale(dir);
    measured_now(dir, measurement(CheckState::Passed)).unwrap();
    assert!(load(dir, &strict()).is_ok());
    // So is a changed threshold in profile.yaml.
    edit(dir, "profile.yaml", |t| {
        t.replacen("version: 4.2.1", "version: 4.2.2", 1)
    });
    stale(dir);
    measured_now(dir, measurement(CheckState::Passed)).unwrap();
    // A comment in profile.yaml changes no content.
    edit(dir, "profile.yaml", |t| format!("# a note\n{t}"));
    assert!(load(dir, &strict()).is_ok());
}

#[test]
fn every_file_the_loader_reads_is_covered_by_the_recorded_digest() {
    // What is read from a bundle: each kind of file the fixture has, and an interim one.
    let fixture: Vec<String> = fixture_files()
        .into_keys()
        .filter(|p| p != "manifest.yaml")
        .collect();
    let kinds = [
        "blobs/",
        "coverage",
        "flows/",
        "handlers/",
        "routes/",
        "vuln-packs/",
    ];
    assert!(
        kinds
            .iter()
            .all(|k| fixture.iter().any(|p| p.starts_with(k))),
        "{fixture:?}"
    );
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    copy_fixture(dir);
    let recorded = {
        measured_now(dir, measurement(CheckState::Passed)).unwrap();
        load(dir, &strict()).unwrap().content_sha256().to_owned()
    };
    let stale = |dir: &Path, what: &str| {
        // Loaded as a farm that does not insist would, and asked.
        let b = load(dir, &LoadOptions::default()).unwrap_or_else(|e| panic!("{what}: {e}"));
        let r = b.gate_verdict(&GatePolicy::requiring([GateCheck::Bytes]));
        assert_eq!(
            r.status,
            GateStatus::NotMeasured,
            "{what}: {:?}",
            r.reasons()
        );
        let loaded = &b.content_sha256()[..16];
        assert_ne!(loaded, &recorded[..16], "{what}");
        assert!(
            r.checks
                .iter()
                .all(|c| c.reason.contains(&recorded[..16]) && c.reason.contains(loaded)),
            "{what}: {:?}",
            r.checks[0].reason
        );
        assert_eq!(b.gate_status(), GateStatus::NotMeasured, "{what}");
        assert!(load(dir, &strict()).is_err(), "{what}");
    };
    for path in &fixture {
        if path == "profile.yaml" {
            continue;
        }
        let file = dir.join(path);
        let before = std::fs::read(&file).unwrap();
        if path.starts_with("blobs/") {
            // A blob is named by its content: a changed one is refused outright, so another
            // one appears instead.
            let extra = b"one more blob";
            let name = hex::encode(sha2::Sha256::digest(extra));
            std::fs::write(dir.join("blobs").join(&name), extra).unwrap();
            write_manifest(dir).unwrap();
            stale(dir, "a blob added");
            std::fs::remove_file(dir.join("blobs").join(&name)).unwrap();
        } else {
            let mut after = before.clone();
            after.extend_from_slice(b"\n# edited\n");
            std::fs::write(&file, after).unwrap();
            write_manifest(dir).unwrap();
            stale(dir, path);
        }
        std::fs::write(&file, before).unwrap();
        write_manifest(dir).unwrap();
        assert!(load(dir, &strict()).is_ok(), "{path} restored");
    }
    // A file added where the loader looks, and one taken away.
    std::fs::create_dir_all(dir.join("interim")).unwrap();
    std::fs::write(dir.join("interim/extra.yaml"), "interim: []\n").unwrap();
    write_manifest(dir).unwrap();
    stale(dir, "an interim file added");
    std::fs::remove_file(dir.join("interim/extra.yaml")).unwrap();
    std::fs::remove_file(dir.join("coverage.yaml")).unwrap();
    write_manifest(dir).unwrap();
    stale(dir, "coverage.yaml removed");
}

#[test]
fn a_bundle_that_changed_while_it_was_measured_gets_no_record() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    copy_fixture(dir);
    std::fs::write(
        dir.join("signature.yaml"),
        "algorithm: ed25519\nkey_id: k\nsignature: AAAA\n",
    )
    .unwrap();
    // What the lab loads and replays …
    let replayed = load(dir, &LoadOptions::default()).unwrap();
    let mut m = measurement(CheckState::Passed);
    m.content_sha256 = replayed.content_sha256().to_owned();
    // … while someone edits the directory.
    edit(dir, "routes/framework.yaml", |t| format!("{t}\n# edited\n"));
    let before = read_dir_files(dir, &LoadOptions::default()).unwrap();
    let e = record_gate(dir, m.clone()).unwrap_err().to_string();
    assert!(e.contains("not recorded"), "{e}");
    // Nothing was touched, the signature included.
    let after = read_dir_files(dir, &LoadOptions::default()).unwrap();
    assert_eq!(before, after);
    assert!(load(dir, &strict()).is_err());
    // A measurement that names no content is of none.
    m.content_sha256 = String::new();
    assert!(record_gate(dir, m).is_err());
    assert!(measured_now(dir, measurement(CheckState::Passed)).is_ok());
    assert!(load(dir, &strict()).is_ok());
}

#[test]
fn recording_removes_a_signature_over_the_old_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    copy_fixture(dir);
    std::fs::write(
        dir.join("signature.yaml"),
        "algorithm: ed25519\nkey_id: k\nsignature: AAAA\n",
    )
    .unwrap();
    let out = measured_now(dir, measurement(CheckState::Passed)).unwrap();
    assert!(out.signature_removed);
    assert!(!dir.join("signature.yaml").exists());
    let b = load(dir, &LoadOptions::default()).unwrap();
    assert_eq!(b.signature(), &rsh_profile::SignatureStatus::Absent);
}

#[test]
fn a_malformed_record_is_refused_with_its_location() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    copy_fixture(dir);
    measured_now(dir, measurement(CheckState::Passed)).unwrap();
    edit(dir, "profile.yaml", |t| {
        t.replacen("2026-12-22T10:00:00Z", "yesterday", 1)
    });
    let e = load(dir, &LoadOptions::default()).unwrap_err();
    assert!(e.contains("RFC 3339"), "{e}");
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    copy_fixture(dir);
    edit(dir, "profile.yaml", |t| {
        t.replacen(
            "      timing: { state: not_measured }",
            "      speed: { state: passed }",
            1,
        )
    });
    let e = load(dir, &LoadOptions::default()).unwrap_err();
    assert!(e.contains("speed"), "{e}");
}

#[test]
fn a_check_recorded_twice_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    copy_fixture(dir);
    let mut m = measurement(CheckState::Passed);
    m.checks
        .insert(GateCheck::Timing, record(CheckState::Failed, None));
    measured_now(dir, m).unwrap();
    // Without the check, the second record would turn the failure into a pass.
    edit(dir, "profile.yaml", |t| {
        let first = "      timing:\n        state: failed\n        detail: test\n";
        let second = "      timing:\n        state: passed\n";
        assert!(t.contains(first), "{t}");
        t.replacen(first, &format!("{first}{second}"), 1)
    });
    let e = load(dir, &LoadOptions::default()).unwrap_err();
    assert!(e.contains("recorded twice"), "{e}");
}
