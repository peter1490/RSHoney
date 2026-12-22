//! What a farm node pulls besides the desired state: the catalogue, the objects it names, the
//! bundle an operator uploads and the report a node sends back. The bundle is the shipped
//! `nginx-1.30.9` one.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{Method, StatusCode};
use rsh_base::TestEnv;
use rsh_core::fleet::catalogue::{CATALOGUE_KIND, NodeCatalogue};
use rsh_core::fleet::signing::{SignedDocument, TrustedKeys};
use rsh_core::{Sha256Digest, Timestamp};
use serde_json::{Value, json};

use rsh_api::modules::fleet::model::{LocalSigner, Signer};

use super::common::{self, Harness, Resp, relaxed};

const PROFILE: &str = "nginx-1.30.9@1.30.9";
const ADDRESS: &str = "198.51.100.10";
const PASSWORD: &str = "Example-Honey-Passw0rd-1";

/// The files of the shipped nginx bundle.
pub(crate) fn nginx_files() -> BTreeMap<String, Bytes> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profiles/nginx/1.30.9/bundle");
    rsh_profile::read_dir_files(&root, &rsh_profile::LoadOptions::default()).expect("bundle")
}

/// The request body of an upload.
pub(crate) fn upload_body(files: &BTreeMap<String, Bytes>) -> Value {
    let files: BTreeMap<&String, String> =
        files.iter().map(|(p, b)| (p, STANDARD.encode(b))).collect();
    json!({ "files": files })
}

fn manifest_sha(files: &BTreeMap<String, Bytes>) -> String {
    Sha256Digest::of(&files["manifest.yaml"]).to_hex()
}

struct Fx {
    h: Harness,
    trusted: TrustedKeys,
    dee: String,
    files: BTreeMap<String, Bytes>,
    persona: String,
    node: String,
    sensor: String,
}

fn persona_body(password: &str) -> Value {
    json!({
        "persona": "web-01",
        "host": {"hostname": "web-01", "fqdn": "web-01.corp.example", "dns_domain": "corp.example"},
        "os": {"family": "linux", "name": "ExampleOS", "version": "1.0"},
        "timezone": "UTC", "install_date": "2025-01-01T00:00:00Z",
        "last_boot": "2025-12-01T00:00:00Z",
        "accounts": [{"username": "deploy", "password": password, "role": "user",
                      "honey": true, "services": ["http"]}]
    })
}

async fn created(h: &Harness, path: &str, token: &str, body: Value) -> Resp {
    let r = h.post(path, token, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{path}: {}", r.text());
    r
}

/// Persona, registered version, sensor, farm node and their tokens; no bundle, no decoy.
async fn setup() -> Fx {
    let signer = Arc::new(LocalSigner::generate(&TestEnv::new(common::START, 99)));
    let mut trusted = TrustedKeys::new();
    trusted.insert(signer.key_id(), signer.verifying_key());
    let h = Harness::build(relaxed(), move |b| b.with_port::<dyn Signer>(signer)).await;
    let dee = h.token("dee", &["deception"]);
    let files = nginx_files();
    let r = created(&h, "/api/v1/personas", &dee, persona_body(PASSWORD)).await;
    let persona = r.json["id"].as_str().expect("persona id").to_owned();
    common::seed_profile_version(&h, &dee, PROFILE, &manifest_sha(&files), "fleet").await;
    let ids = TestEnv::new(common::START, 777);
    let sensor = rsh_core::SensorId::generate(&ids).to_string();
    created(
        &h,
        "/api/v1/sensors",
        &dee,
        json!({"id": sensor, "name": "sensor-eu-1", "group": "eu", "addresses": [ADDRESS],
               "tunnel_public_key": "dGVzdC1rZXk", "state": "active"}),
    )
    .await;
    created(
        &h,
        "/api/v1/farm-nodes",
        &dee,
        json!({"name": "farm-1", "max_sessions": 8, "state": "active"}),
    )
    .await;
    let token = |path: String| {
        let h = &h;
        let dee = &dee;
        async move {
            let r = h.post(&path, dee, json!({})).await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
            r.json["token"].as_str().expect("token").to_owned()
        }
    };
    let node = token("/api/v1/farm-nodes/farm-1/credentials".to_owned()).await;
    let sensor_token = token(format!("/api/v1/sensors/{sensor}/credentials")).await;
    Fx {
        h,
        trusted,
        dee,
        files,
        persona,
        node,
        sensor: sensor_token,
    }
}

async fn upload(fx: &Fx, files: &BTreeMap<String, Bytes>) -> Resp {
    fx.h.call(
        Method::PUT,
        &format!("/api/v1/profile-versions/{PROFILE}/bundle"),
        Some(&fx.dee),
        Some(upload_body(files)),
    )
    .await
}

/// Creates the decoy and puts it in service.
async fn deploy(fx: &Fx) -> String {
    let ids = TestEnv::new(common::START, 778);
    let id = rsh_core::DecoyId::generate(&ids).to_string();
    created(
        &fx.h,
        "/api/v1/decoys",
        &fx.dee,
        json!({"id": id, "name": "web", "persona": fx.persona,
               "profiles": [{"profile": PROFILE,
                             "surfaces": [{"port": 8080, "protocol": "http"}]}],
               "addresses": [ADDRESS], "sensor_group": "eu", "exposure": "internal",
               "lifecycle": "draft"}),
    )
    .await;
    let path = format!("/api/v1/decoys/{id}");
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let r =
        fx.h.call_with(
            Method::POST,
            &format!("{path}/lifecycle"),
            Some(&fx.dee),
            Some(json!({"state": "active"})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.json.get("publication_error").is_none(), "{}", r.text());
    id
}

async fn catalogue(fx: &Fx) -> NodeCatalogue {
    let r = fx.h.get("/api/v1/nodes/catalogue", &fx.node).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    fx.h.contract().check("pullNodeCatalogue", &r);
    let doc: SignedDocument = serde_json::from_value(r.json.clone()).expect("signed document");
    assert_eq!(doc.kind, CATALOGUE_KIND);
    NodeCatalogue::verify(&doc, &fx.trusted, 1 << 22).expect("verifies")
}

async fn object(fx: &Fx, token: &str, sha: &Sha256Digest) -> Resp {
    fx.h.get(&format!("/api/v1/nodes/objects/{}", sha.to_hex()), token)
        .await
}

async fn desired_generation(fx: &Fx) -> u64 {
    let r = fx.h.get("/api/v1/desired-state", &fx.dee).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    r.json["generation"].as_u64().expect("generation")
}

#[tokio::test]
async fn a_node_pulls_what_its_decoys_refer_to() {
    let fx = setup().await;
    let r = upload(&fx, &fx.files).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    fx.h.contract().check("uploadProfileBundle", &r);
    assert_eq!(r.json["bundle_sha256"], manifest_sha(&fx.files));
    assert_eq!(r.json["files"].as_u64(), Some(fx.files.len() as u64));
    // No deployed decoy yet: nothing to publish.
    assert!(r.json.get("publication").is_none(), "{}", r.text());

    deploy(&fx).await;
    let c = catalogue(&fx).await;
    assert_eq!(c.generation, desired_generation(&fx).await);
    assert_eq!(c.personas.len(), 1);
    assert_eq!(c.personas[0].id.to_string(), fx.persona);
    assert_eq!(c.releases.len(), 1);
    let release = &c.releases[0];
    assert_eq!(release.profile.to_string(), PROFILE);
    assert_eq!(release.manifest.sha256.to_hex(), manifest_sha(&fx.files));
    assert!(release.signature.is_none());

    let r = object(&fx, &fx.node, &c.personas[0].sha256).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.headers.get("cache-control").unwrap(), "no-store");
    assert!(c.personas[0].object().matches(&r.bytes));
    let persona: Value = serde_json::from_slice(&r.bytes).expect("persona json");
    // Honey passwords travel on this path, to this principal.
    assert_eq!(persona["accounts"][0]["password"], PASSWORD);

    let r = object(&fx, &fx.node, &release.manifest.sha256).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.bytes, fx.files["manifest.yaml"].to_vec());
    for (path, bytes) in &fx.files {
        let r = object(&fx, &fx.node, &Sha256Digest::of(bytes)).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert_eq!(r.bytes, bytes.to_vec(), "{path}");
    }

    // Nothing the catalogue does not name.
    let r = object(&fx, &fx.node, &Sha256Digest::of(b"elsewhere")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = fx.h.get("/api/v1/nodes/objects/zz", &fx.node).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Farm nodes only.
    for path in [
        "/api/v1/nodes/catalogue".to_owned(),
        format!("/api/v1/nodes/objects/{}", c.personas[0].sha256.to_hex()),
    ] {
        assert_eq!(
            fx.h.get(&path, &fx.sensor).await.status,
            StatusCode::FORBIDDEN,
            "{path}"
        );
        for user in [fx.dee.clone(), fx.h.token("vic", &["viewer"])] {
            let status = fx.h.get(&path, &user).await.status;
            assert!(status.is_client_error(), "{path}: {status}");
        }
    }

    // Signed again with a later time, as the desired state is.
    fx.h.env.advance(Duration::from_secs(120));
    let again = catalogue(&fx).await;
    assert_eq!(again.generation, c.generation);
    assert!(again.issued_at > c.issued_at);
    assert_eq!(again.personas, c.personas);
}

#[tokio::test]
async fn a_bundle_uploaded_after_deployment_is_published() {
    let fx = setup().await;
    deploy(&fx).await;
    let before = catalogue(&fx).await;
    assert!(before.releases.is_empty(), "no bundle yet");
    assert_eq!(before.personas.len(), 1);
    let r = upload(&fx, &fx.files).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.json["publication"]["generation"].as_u64() > Some(before.generation));
    let after = catalogue(&fx).await;
    assert!(after.generation > before.generation);
    assert_eq!(after.releases.len(), 1);
}

#[tokio::test]
async fn a_replaced_persona_reaches_the_nodes() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    deploy(&fx).await;
    let before = catalogue(&fx).await;
    let path = format!("/api/v1/personas/{}", fx.persona);
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let mut next = persona_body("Another-Honey-Passw0rd-2");
    next["id"] = json!(fx.persona);
    let r =
        fx.h.call_with(
            Method::PUT,
            &path,
            Some(&fx.dee),
            Some(next),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let after = catalogue(&fx).await;
    assert!(after.generation > before.generation);
    assert_ne!(after.personas[0].sha256, before.personas[0].sha256);
    // The old object is gone with the old catalogue; the new one is served.
    let r = object(&fx, &fx.node, &before.personas[0].sha256).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = object(&fx, &fx.node, &after.personas[0].sha256).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&r.bytes).contains("Another-Honey-Passw0rd-2"));
    // No password in the audit log.
    let audit = format!("{:?}", fx.h.audit.records());
    assert!(!audit.contains("Honey-Passw0rd"), "{audit}");
}

#[tokio::test]
async fn a_persona_no_deployed_decoy_uses_publishes_nothing() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    deploy(&fx).await;
    let generation = desired_generation(&fx).await;
    let r = created(&fx.h, "/api/v1/personas", &fx.dee, persona_body(PASSWORD)).await;
    let other = r.json["id"].as_str().expect("id").to_owned();
    let path = format!("/api/v1/personas/{other}");
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let mut next = persona_body("Unused-Honey-Passw0rd-3");
    next["id"] = json!(other);
    let r =
        fx.h.call_with(
            Method::PUT,
            &path,
            Some(&fx.dee),
            Some(next),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(desired_generation(&fx).await, generation);
}

#[tokio::test]
async fn uploads_that_are_not_the_registered_bundle_are_refused() {
    let fx = setup().await;
    let path = format!("/api/v1/profile-versions/{PROFILE}/bundle");
    let put = |token: &str, body: Value| {
        let h = &fx.h;
        let path = path.clone();
        let token = token.to_owned();
        async move { h.call(Method::PUT, &path, Some(&token), Some(body)).await }
    };
    let viewer = fx.h.token("vic", &["viewer"]);
    let r = put(&viewer, upload_body(&fx.files)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());

    let mut changed = fx.files.clone();
    let mut manifest = changed["manifest.yaml"].to_vec();
    manifest.push(b'\n');
    changed.insert("manifest.yaml".into(), manifest.into());
    let r = put(&fx.dee, upload_body(&changed)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    assert!(r.text().contains("bundle_sha256"), "{}", r.text());

    let mut without = fx.files.clone();
    without.remove("manifest.yaml");
    let r = put(&fx.dee, upload_body(&without)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());

    let mut tampered = fx.files.clone();
    tampered.insert(
        "profile.yaml".into(),
        Bytes::from_static(b"id: nginx-1.30.9\n"),
    );
    let r = put(&fx.dee, upload_body(&tampered)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());

    let r = put(&fx.dee, json!({"files": {"manifest.yaml": "!!!"}})).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());

    // A path that leaves the bundle is not a bundle path.
    let mut escaping = fx.files.clone();
    escaping.insert("../../escape".into(), Bytes::from_static(b"x"));
    let r = put(&fx.dee, upload_body(&escaping)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());

    // The bundle of another version.
    common::seed_profile_version(
        &fx.h,
        &fx.dee,
        "nginx-1.30.9@9.9.9",
        &manifest_sha(&fx.files),
        "fleet",
    )
    .await;
    let r =
        fx.h.call(
            Method::PUT,
            "/api/v1/profile-versions/nginx-1.30.9@9.9.9/bundle",
            Some(&fx.dee),
            Some(upload_body(&fx.files)),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());

    common::seed_profile_version(
        &fx.h,
        &fx.dee,
        "nginx-1.30.9@0.0.1",
        &manifest_sha(&fx.files),
        "withdrawn",
    )
    .await;
    let r =
        fx.h.call(
            Method::PUT,
            "/api/v1/profile-versions/nginx-1.30.9@0.0.1/bundle",
            Some(&fx.dee),
            Some(upload_body(&fx.files)),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());

    let r =
        fx.h.call(
            Method::PUT,
            "/api/v1/profile-versions/none@1/bundle",
            Some(&fx.dee),
            Some(upload_body(&fx.files)),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
}

#[tokio::test]
async fn an_upload_over_its_limit_is_refused() {
    use rsh_api::modules::fleet::delivery::BundleLimits;
    let h = Harness::build(relaxed(), |b| {
        b.with_port::<BundleLimits>(Arc::new(BundleLimits {
            body_bytes: 1024,
            total_bytes: 1024,
            file_bytes: 512,
            files: 2,
        }))
    })
    .await;
    let dee = h.token("dee", &["deception"]);
    common::seed_profile_version(&h, &dee, PROFILE, &"ab".repeat(32), "fleet").await;
    let put = |body: Value| {
        let h = &h;
        let dee = &dee;
        async move {
            h.call(
                Method::PUT,
                &format!("/api/v1/profile-versions/{PROFILE}/bundle"),
                Some(dee),
                Some(body),
            )
            .await
        }
    };
    let r = put(json!({"files": {"manifest.yaml": "a".repeat(2000)}})).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.text());
    let r = put(json!({"files": {"manifest.yaml": STANDARD.encode([0u8; 600])}})).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let r = put(json!({"files": {"a": "", "b": "", "c": ""}})).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
}

#[tokio::test]
async fn a_node_report_is_shown_in_fleet_health() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    let decoy = deploy(&fx).await;
    let report = json!({
        "desired_generation": 3, "catalogue_generation": 3,
        "releases": [{"profile": PROFILE, "bundle_sha256": manifest_sha(&fx.files),
                      "source": "delivered", "decoys": [decoy]}],
        "problems": [{"kind": "release", "name": PROFILE, "code": "bad_signature"}],
        "failed": [{"decoy": decoy, "code": "content_unavailable"}]
    });
    let r =
        fx.h.post("/api/v1/nodes/report", &fx.node, report.clone())
            .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let r = fx.h.get("/api/v1/fleet/health", &fx.dee).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    fx.h.contract().check("getFleetHealth", &r);
    let farm = r.json["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == "farm-1")
        .unwrap();
    assert_eq!(farm["status"], "lagging", "{farm}");
    assert_eq!(farm["content"]["report"]["releases"][0]["profile"], PROFILE);
    assert_eq!(
        farm["content"]["report"]["failed"][0]["code"],
        "content_unavailable"
    );
    let at: Timestamp = serde_json::from_value(farm["content"]["reported_at"].clone()).unwrap();
    assert!(at.unix_seconds() > 0);

    let mut long = report.clone();
    long["problems"][0]["name"] = json!("x".repeat(2000));
    let r = fx.h.post("/api/v1/nodes/report", &fx.node, long).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let r = fx.h.post("/api/v1/nodes/report", &fx.sensor, report).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
}

#[tokio::test]
async fn a_retired_farm_node_gets_nothing() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    deploy(&fx).await;
    let path = "/api/v1/farm-nodes/farm-1";
    let tag = fx.h.get(path, &fx.dee).await.etag();
    let r =
        fx.h.call_with(
            Method::PUT,
            path,
            Some(&fx.dee),
            Some(json!({"name": "farm-1", "max_sessions": 8, "state": "retired"})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = fx.h.get("/api/v1/nodes/catalogue", &fx.node).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
}
