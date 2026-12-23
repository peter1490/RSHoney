//! Bundle loading: integrity, signature slot, fidelity gate and validation errors with
//! precise locations.

mod common;

use std::sync::Arc;

use bytes::Bytes;
use common::*;
use rsh_profile::{
    Bundle, BundleError, GateStatus, LoadOptions, Severity, SignatureStatus, SignatureVerifier,
    write_manifest,
};

fn error_of(files: std::collections::BTreeMap<String, Bytes>, opts: &LoadOptions) -> BundleError {
    match Bundle::from_files(files, opts) {
        Ok(_) => panic!("bundle unexpectedly loads"),
        Err(e) => e,
    }
}

fn first_error(e: &BundleError) -> &rsh_profile::Diagnostic {
    e.errors().next().expect("at least one error")
}

// --- The fixture -------------------------------------------------------------------------------

#[test]
fn fixture_loads_with_integrity() {
    let b = load_fixture();
    assert_eq!(b.id(), "illustrative-gateway");
    assert_eq!(b.spec().product.build, "4.2.1-1187");
    let manifest = std::fs::read(fixture_dir().join("manifest.yaml")).expect("manifest");
    assert_eq!(b.digest(), sha256_hex(&manifest));
    assert_eq!(b.signature(), &SignatureStatus::Absent);
    assert_eq!(b.gate_status(), GateStatus::Passed);
    assert!(b.warnings().is_empty(), "{:?}", b.warnings());
    assert_eq!(b.surfaces().len(), 2);
    assert_eq!(b.connection_policy()["keep_alive_timeout_ms"], 5000);
    assert_eq!(b.coverage().expect("coverage")["requests_replayed"], 120);
    assert_eq!(
        b.packs().map(|p| p.id.as_str()).collect::<Vec<_>>(),
        ["illustrative-traversal"]
    );
    assert!(b.route_ids().any(|r| r == "traversal-trigger"));
    let h = b.handler_module("diag").expect("handler");
    assert!(h.bytes.starts_with(b"\0asm"));
    assert!(
        b.blob("85e51a985603144bbfb05ea11e3ca4112dcdc75e49df0264eaabaf31792b0f5a")
            .is_some()
    );
}

fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(b))
}

#[test]
fn write_manifest_produces_a_loadable_bundle() {
    let dir = tempfile::tempdir().expect("tempdir");
    for (path, bytes) in fixture_files() {
        if path == "manifest.yaml" {
            continue;
        }
        let p = dir.path().join(&path);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, &bytes).expect("write");
    }
    let m = write_manifest(dir.path()).expect("manifest");
    assert_eq!(m.files.len(), fixture_files().len() - 1);
    let b = Bundle::load_dir(dir.path(), &LoadOptions::default()).expect("loads");
    assert_eq!(b.id(), "illustrative-gateway");
}

// --- Integrity ---------------------------------------------------------------------------------

#[test]
fn tampered_file_is_refused() {
    let mut files = fixture_files();
    let blob = "blobs/1e6639ec82ff591269aef77e1c2c8b5b4c13ade3ca55debf9974644d2abf06f2";
    let mut v = files[blob].to_vec();
    v[100] ^= 1;
    files.insert(blob.into(), Bytes::from(v));
    let e = error_of(files, &LoadOptions::default());
    assert!(e.mentions("does not match its manifest digest"), "{e}");
    assert!(e.mentions("blob content does not match its name"), "{e}");
}

#[test]
fn unlisted_and_missing_files_are_refused() {
    let mut files = fixture_files();
    files.insert(
        "routes/extra.yaml".into(),
        Bytes::from_static(b"routes: []\n"),
    );
    let e = error_of(files, &LoadOptions::default());
    assert!(e.mentions("file is not listed in manifest.yaml"), "{e}");
    assert_eq!(first_error(&e).location.file, "routes/extra.yaml");

    let mut files = fixture_files();
    files.remove("flows/login.yaml");
    let e = error_of(files, &LoadOptions::default());
    assert!(
        e.mentions("listed file `flows/login.yaml` is missing"),
        "{e}"
    );
}

#[test]
fn manifest_is_required_by_default() {
    let mut files = fixture_files();
    files.remove("manifest.yaml");
    let e = error_of(files.clone(), &LoadOptions::default());
    assert!(e.mentions("manifest.yaml is required"), "{e}");
    assert!(Bundle::from_files(files, &no_manifest()).is_ok());
}

#[test]
fn unexpected_layout_is_refused() {
    let e = load_error(&[("notes.txt", Some("hello"))]);
    assert!(e.mentions("unexpected file in bundle layout"), "{e}");
    let e = load_error(&[("blobs/abc", Some("x"))]);
    assert!(e.mentions("unexpected file in bundle layout"), "{e}");
    let e = load_error(&[("vuln-packs/ghost/routes/a.yaml", Some("routes: []\n"))]);
    assert!(e.mentions("pack directory has no pack.yaml"), "{e}");
}

#[test]
fn size_limits_apply() {
    let opts = LoadOptions {
        max_yaml_bytes: 1000,
        ..no_manifest()
    };
    let e = error_of(edited_files(&[]), &opts);
    assert!(e.mentions("YAML file larger than 1000 bytes"), "{e}");
    let opts = LoadOptions {
        max_files: 3,
        ..no_manifest()
    };
    assert!(error_of(edited_files(&[]), &opts).mentions("too many files"));
}

// --- Signature slot ----------------------------------------------------------------------------

struct Verifier {
    accept: bool,
}

impl SignatureVerifier for Verifier {
    fn verify(
        &self,
        algorithm: &str,
        key_id: &str,
        message: &[u8],
        sig: &[u8],
    ) -> Result<(), String> {
        assert_eq!(algorithm, "test-hmac");
        assert_eq!(key_id, "k1");
        assert!(message.starts_with(b"# UNVERIFIED"));
        if self.accept && sig == b"good" {
            Ok(())
        } else {
            Err("bad signature".into())
        }
    }
}

fn signed(sig_b64: &str) -> std::collections::BTreeMap<String, Bytes> {
    let mut files = fixture_files();
    files.insert(
        "signature.yaml".into(),
        Bytes::from(format!(
            "algorithm: test-hmac\nkey_id: k1\nsignature: {sig_b64}\n"
        )),
    );
    files
}

#[test]
fn signatures() {
    // "good" in base64.
    let opts = |accept: bool, require: bool| LoadOptions {
        verifier: Some(Arc::new(Verifier { accept })),
        require_signature: require,
        ..LoadOptions::default()
    };
    let b = Bundle::from_files(signed("Z29vZA=="), &opts(true, true)).expect("verified");
    assert!(matches!(b.signature(), SignatureStatus::Verified { key_id, .. } if key_id == "k1"));

    let e = error_of(signed("YmFk"), &opts(true, false));
    assert!(e.mentions("signature rejected: bad signature"), "{e}");
    let e = error_of(signed("not*base64"), &opts(true, false));
    assert!(e.mentions("invalid base64"), "{e}");

    // No verifier: reported as unverified, refused when a signature is required.
    let b = Bundle::from_files(signed("Z29vZA=="), &LoadOptions::default()).expect("loads");
    assert!(matches!(b.signature(), SignatureStatus::Unverified { .. }));
    let e = error_of(
        fixture_files(),
        &LoadOptions {
            require_signature: true,
            ..LoadOptions::default()
        },
    );
    assert!(e.mentions("a signature is required"), "{e}");
}

// --- Fidelity gate -----------------------------------------------------------------------------

/// The gate of a bundle holds for one content, named by a digest. It has to be the same in
/// every program: the lab, which measures, and the node, which refuses what was not measured,
/// are built with different features of `serde_json`.
#[test]
fn published_measurements_apply_to_the_published_content() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
    let mut seen = 0;
    for product in std::fs::read_dir(&root).expect("profiles") {
        let product = product.expect("entry").path();
        if !product.is_dir() {
            continue;
        }
        for version in std::fs::read_dir(product).expect("versions") {
            let dir = version.expect("entry").path().join("bundle");
            if !dir.join("profile.yaml").is_file() {
                continue;
            }
            let b = Bundle::load_dir(&dir, &LoadOptions::default()).expect("loads");
            let at = dir.display();
            let measured = b.spec().fidelity_gate.measured.as_ref();
            let recorded = &measured.expect("measured").content_sha256;
            assert_eq!(recorded, b.content_sha256(), "{at}");
            seen += 1;
        }
    }
    assert!(seen >= 4, "{seen} published bundles");
}

#[test]
fn the_order_of_free_form_keys_does_not_change_the_content() {
    let digest = |policy: &str| {
        let profile = replace_in("profile.yaml", "connection_policy:\n", policy);
        load_edited(&[("profile.yaml", Some(&profile))])
            .content_sha256()
            .to_owned()
    };
    let one = digest("connection_policy:\n  zz: { b: 1, a: [{ d: 1, c: 2 }] }\n  aa: 1\n");
    let two = digest("connection_policy:\n  aa: 1\n  zz: { a: [{ c: 2, d: 1 }], b: 1 }\n");
    assert_eq!(one, two);
}

#[test]
fn fidelity_gate() {
    let profile = replace_in(
        "profile.yaml",
        "      bytes: { state: passed, value: 0.93,",
        "      bytes: { state: passed, value: 0.80,",
    );
    let b = load_edited(&[("profile.yaml", Some(&profile))]);
    assert!(
        matches!(b.gate_status(), GateStatus::Failed(r) if r.iter().any(|x| x.contains("byte_parity")))
    );
    let opts = LoadOptions {
        require_gate_pass: true,
        ..no_manifest()
    };
    let e = error_of(edited_files(&[("profile.yaml", Some(&profile))]), &opts);
    assert!(e.mentions("fidelity gate not passed"), "{e}");

    let text = replace_in("profile.yaml", "  measured:\n", "  measured:\n");
    let from = text.find("  measured:\n").expect("measured block");
    let to = text.find("\nencoders:").expect("end of the gate block");
    let profile = format!("{}{}", &text[..from], &text[to..]);
    let b = load_edited(&[("profile.yaml", Some(&profile))]);
    assert_eq!(b.gate_status(), GateStatus::NotMeasured);
}

// --- Validation with precise locations ---------------------------------------------------------

#[test]
fn yaml_syntax_error_has_line_and_column() {
    let e = load_error(&[("routes/kernel.yaml", Some("routes:\n  - id: [unclosed\n"))]);
    let d = first_error(&e);
    assert_eq!(d.location.file, "routes/kernel.yaml");
    assert!(
        d.location.line.is_some() && d.location.column.is_some(),
        "{d}"
    );
}

#[test]
fn unknown_field_is_located() {
    let routes = replace_in(
        "routes/kernel.yaml",
        "    priority: 10\n",
        "    priority: 10\n    prioritty: 11\n",
    );
    let e = load_error(&[("routes/kernel.yaml", Some(&routes))]);
    let d = first_error(&e);
    assert_eq!(d.location.file, "routes/kernel.yaml");
    assert_eq!(d.location.path, "routes[0].prioritty");
    assert_eq!(d.location.line, Some(9));
    assert!(d.message.contains("unknown field `prioritty`"), "{d}");
}

#[test]
fn unknown_condition_variant_is_located() {
    let routes = replace_in(
        "routes/kernel.yaml",
        "when: { method: { equals: TRACK } }",
        "when: { methd: { equals: TRACK } }",
    );
    let e = load_error(&[("routes/kernel.yaml", Some(&routes))]);
    let d = first_error(&e);
    assert_eq!(d.location.path, "routes[0].when.methd");
    assert!(d.message.contains("unknown variant `methd`"), "{d}");
}

#[test]
fn template_errors_are_located() {
    let routes = replace_in(
        "routes/webserver.yaml",
        "[Server, \"${server_name}\"]",
        "[Server, \"${server_nam}\"]",
    );
    let e = load_error(&[("routes/webserver.yaml", Some(&routes))]);
    let d = first_error(&e);
    assert_eq!(d.location.file, "routes/webserver.yaml");
    assert_eq!(d.location.path, "routes[0].response.headers[1].value");
    assert!(d.message.contains("unknown variable `server_nam`"), "{d}");

    // `body.length` is not available inside the body itself.
    let routes = replace_in(
        "routes/framework.yaml",
        "{\"id\":${param.id}",
        "{\"id\":${body.length}",
    );
    let e = load_error(&[("routes/framework.yaml", Some(&routes))]);
    assert!(
        e.mentions("only available in status, headers and trailers"),
        "{e}"
    );

    // Parameters exist only on parametric routes, and only those declared.
    let routes = replace_in(
        "routes/framework.yaml",
        "{\"id\":${param.id}",
        "{\"id\":${param.uid}",
    );
    assert!(load_error(&[("routes/framework.yaml", Some(&routes))]).mentions("no parameter `uid`"));

    // Unknown encoder.
    let routes = replace_in(
        "routes/framework.yaml",
        "${req.query.q | js_string}",
        "${req.query.q | jss}",
    );
    assert!(load_error(&[("routes/framework.yaml", Some(&routes))]).mentions("jss"));

    // Texts cannot read the request.
    let profile = replace_in(
        "profile.yaml",
        "  motd: \"Welcome",
        "  bad: \"${req.path}\"\n  motd: \"Welcome",
    );
    assert!(load_error(&[("profile.yaml", Some(&profile))]).mentions("request is not available"));
}

#[test]
fn reference_errors() {
    let routes = replace_in("routes/webserver.yaml", "blob: 1e6639ec", "blob: 0e6639ec");
    let e = load_error(&[("routes/webserver.yaml", Some(&routes))]);
    assert!(e.mentions("is not in blobs/"), "{e}");
    assert!(e.mentions("routes[3].response.body.blob"), "{e}");

    let routes = replace_in(
        "routes/framework.yaml",
        "events: [{ flow: login, event: logout }]",
        "events: [{ flow: logn, event: logout }]",
    );
    assert!(
        load_error(&[("routes/framework.yaml", Some(&routes))])
            .mentions("unknown or invisible flow `logn`")
    );

    let routes = replace_in(
        "routes/framework.yaml",
        "events: [{ flow: login, event: logout }]",
        "events: [{ flow: login, event: logot }]",
    );
    assert!(
        load_error(&[("routes/framework.yaml", Some(&routes))])
            .mentions("has no transition on `logot`")
    );

    let flow = replace_in("flows/login.yaml", "    to: locked\n", "    to: lockd\n");
    assert!(load_error(&[("flows/login.yaml", Some(&flow))]).mentions("unknown state `lockd`"));

    let routes = replace_in(
        "routes/framework.yaml",
        "    latency: api\n",
        "    latency: apii\n",
    );
    assert!(
        load_error(&[("routes/framework.yaml", Some(&routes))])
            .mentions("unknown latency class `apii`")
    );

    let routes = replace_in("routes/framework.yaml", "name: diag", "name: diagx");
    assert!(
        load_error(&[("routes/framework.yaml", Some(&routes))])
            .mentions("handler `diagx` is not in handlers/")
    );

    let routes = replace_in(
        "routes/kernel.yaml",
        "  - id: kernel-bad-request\n    layer: kernel\n",
        "  - id: kernel-bad-request\n    layer: kernal\n",
    );
    assert!(
        load_error(&[("routes/kernel.yaml", Some(&routes))]).mentions("unknown layer `kernal`")
    );

    let routes = replace_in(
        "routes/kernel.yaml",
        "id: kernel-bad-request",
        "id: kernel-drop-track",
    );
    assert!(load_error(&[("routes/kernel.yaml", Some(&routes))]).mentions("duplicate route id"));

    let profile = replace_in(
        "profile.yaml",
        "    fallback: api-error\n",
        "    fallback: traversal-detect\n",
    );
    assert!(load_error(&[("profile.yaml", Some(&profile))]).mentions("belongs to a vuln pack"));
}

#[test]
fn structural_errors() {
    // Variable reference cycle.
    let profile = replace_in(
        "profile.yaml",
        "  version_label: { template: \"${fact.product.version_label}\" }\n",
        "  version_label: { template: \"${loop_b}\" }\n  loop_b: { template: \"${version_label}\" }\n",
    );
    assert!(load_error(&[("profile.yaml", Some(&profile))]).mentions("reference cycle"));

    // Two generators on one variable.
    let profile = replace_in(
        "profile.yaml",
        "  server_name: { literal: DemoGateway }",
        "  server_name: { literal: DemoGateway, fact: host.name }",
    );
    assert!(load_error(&[("profile.yaml", Some(&profile))]).mentions("exactly one generator"));

    // Invalid regular expression.
    let routes = replace_in(
        "routes/framework.yaml",
        "regex: \"^[0-9]{1,6}$\"",
        "regex: \"^[0-9\"",
    );
    let e = load_error(&[("routes/framework.yaml", Some(&routes))]);
    assert!(
        e.mentions("routes[7].when") && e.mentions("invalid regex"),
        "{e}"
    );

    // Splices outside the blob.
    let routes = replace_in(
        "routes/webserver.yaml",
        "{ at: 222, len: 8,",
        "{ at: 9999, len: 8,",
    );
    assert!(
        load_error(&[("routes/webserver.yaml", Some(&routes))]).mentions("splices must be sorted")
    );

    // A response needs exactly one form.
    let routes = replace_in(
        "routes/kernel.yaml",
        "      silent: true\n",
        "      silent: true\n      status: HTTP/1.1 200 OK\n",
    );
    assert!(
        load_error(&[("routes/kernel.yaml", Some(&routes))])
            .mentions("exactly one of `status`, `raw`, `handler`")
    );

    // Pack identity.
    let pack = replace_in(
        "vuln-packs/illustrative-traversal/pack.yaml",
        "id: illustrative-traversal",
        "id: other-pack",
    );
    assert!(
        load_error(&[("vuln-packs/illustrative-traversal/pack.yaml", Some(&pack))])
            .mentions("differs from its directory")
    );

    // A stage on a profile route; a pack route without a stage.
    let routes = replace_in(
        "routes/kernel.yaml",
        "    priority: 10\n",
        "    priority: 10\n    stage: detect\n",
    );
    assert!(
        load_error(&[("routes/kernel.yaml", Some(&routes))])
            .mentions("only vuln-pack routes have a stage")
    );
    let routes = replace_in(
        "vuln-packs/illustrative-traversal/routes/traversal.yaml",
        "    stage: detect\n",
        "",
    );
    assert!(
        load_error(&[(
            "vuln-packs/illustrative-traversal/routes/traversal.yaml",
            Some(&routes)
        )])
        .mentions("names its stage")
    );

    // Unsupported format.
    let profile = replace_in(
        "profile.yaml",
        "format: rsh-profile/1",
        "format: rsh-profile/9",
    );
    assert!(load_error(&[("profile.yaml", Some(&profile))]).mentions("unsupported format"));
}

#[test]
fn all_errors_are_reported_together() {
    let routes = replace_in(
        "routes/webserver.yaml",
        "[Server, \"${server_name}\"]",
        "[Server, \"${nope1}\"]",
    );
    let flow = replace_in("flows/login.yaml", "    to: locked\n", "    to: nope2\n");
    let e = load_error(&[
        ("routes/webserver.yaml", Some(&routes)),
        ("flows/login.yaml", Some(&flow)),
    ]);
    assert!(e.mentions("nope1") && e.mentions("nope2"), "{e}");
    assert!(e.errors().count() >= 2);
    assert!(
        e.diagnostics
            .iter()
            .all(|d| d.severity == Severity::Error || d.severity == Severity::Warning)
    );
    assert!(e.to_string().starts_with("profile bundle refused"));
}

#[test]
fn warnings_do_not_refuse() {
    let profile = replace_in(
        "profile.yaml",
        "layers:\n  - id: kernel\n",
        "layers:\n  - id: catch-all\n  - id: kernel\n",
    );
    let b = load_edited(&[("profile.yaml", Some(&profile))]);
    assert!(
        b.warnings()
            .iter()
            .any(|w| w.message.contains("later layers are unreachable"))
    );
}

// --- Generating the format ---------------------------------------------------------------------

/// Every fixture document survives parse → `spec::to_yaml` → parse unchanged, so a compiler
/// can generate bundles from the spec types.
#[test]
fn spec_documents_round_trip_through_to_yaml() {
    use rsh_profile::spec::{self, FlowSpec, PackSpec, ProfileSpec, RouteFileSpec};
    fn round<T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(
        path: &str,
        bytes: &[u8],
    ) {
        let v: T = spec::from_yaml(path, bytes).unwrap_or_else(|d| panic!("{d}"));
        let yaml = spec::to_yaml(&v).expect("serialises");
        let back: T =
            spec::from_yaml(path, yaml.as_bytes()).unwrap_or_else(|d| panic!("{d}\n{yaml}"));
        assert_eq!(back, v, "{path}");
    }
    for (path, bytes) in fixture_files() {
        if path == "profile.yaml" {
            round::<ProfileSpec>(&path, &bytes);
        } else if path.ends_with("pack.yaml") {
            round::<PackSpec>(&path, &bytes);
        } else if path.contains("routes/") {
            round::<RouteFileSpec>(&path, &bytes);
        } else if path.contains("flows/") {
            round::<FlowSpec>(&path, &bytes);
        }
    }
}
