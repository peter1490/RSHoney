//! What a farm node pulls besides the desired state: the catalogue, the objects it names, the
//! bundle an operator uploads and the report a node sends back. The bundle is the shipped
//! `nginx-1.30.9` one.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{Method, StatusCode};
use rsh_base::{BoxFuture, Env, SystemEnv, TestEnv};
use rsh_core::fleet::catalogue::{CATALOGUE_KIND, NodeCatalogue};
use rsh_core::fleet::signing::{SignedDocument, TrustedKeys};
use rsh_core::fleet::{Decoy, FarmNode};
use rsh_core::ports::memory::MemoryObjectStore;
use rsh_core::ports::{ObjectStore, PortError, StoredObject};
use rsh_core::{Sha256Digest, Timestamp};
use rsh_farm::config::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::node::{Node, NodeOptions};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use rsh_api::app::ApiBuilder;
use rsh_api::backend::StoreBackend;
use rsh_api::list::{ListQuery, PageOut};
use rsh_api::modules::fleet::delivery::BundleObjects;
use rsh_api::modules::fleet::model::{LocalSigner, SignError, Signer};
use rsh_api::modules::shared::Stored;
use rsh_api::modules::world::model::GeneratedWorld;
use rsh_api::modules::world::ports::WorldPolicy;
use rsh_api::store::{Keyed, MemoryRepository, Repository, StoreError, Versioned};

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
    /// The control plane's signing key as a node pins it: id and hex public key.
    signing: (String, String),
    dee: String,
    files: BTreeMap<String, Bytes>,
    persona: String,
    node: String,
    sensor: String,
    /// Makes every signature fail while set.
    signing_down: Arc<AtomicBool>,
}

/// The signer, which can be made to fail.
struct FlakySigner {
    inner: Arc<LocalSigner>,
    down: Arc<AtomicBool>,
}

impl Signer for FlakySigner {
    fn key_id(&self) -> String {
        self.inner.key_id()
    }
    fn sign<'a>(
        &'a self,
        kind: &'a str,
        payload: &'a Value,
    ) -> BoxFuture<'a, Result<SignedDocument, SignError>> {
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SignError("signer down".into())) });
        }
        self.inner.sign(kind, payload)
    }
}

fn persona_body(password: &str) -> Value {
    json!({
        "persona": "web-01",
        "host": {"hostname": "web-01", "fqdn": "web-01.corp.example", "dns_domain": "corp.example"},
        "os": {"family": "linux", "name": "ExampleOS", "version": "1.0"},
        "timezone": "UTC", "install_date": "2025-01-01T00:00:00Z",
        "last_boot": "2025-12-01T00:00:00Z",
        "accounts": [{"username": "deploy", "password": password, "role": "user",
                      "honey": true, "services": ["http"]}],
        // What the nginx bundle renders: the values of its own lab persona
        // (`.lab/persona-illustrative.yaml`, invented organisation).
        "facts": {
            "admin_email": "webmaster@northwind-trading.example",
            "canonical_host": "www.northwind-trading.example",
            "city": "London",
            "content_mtime": {"epoch_hex": "69b529dd",
                              "http_date": "Sat, 14 Mar 2026 09:26:53 GMT",
                              "nginx_autoindex": "14-Mar-2026 09:26"},
            "domain": "northwind-trading.example",
            "organisation": "Northwind Trading Ltd",
            "phone": "+44 20 7946 0321",
            "server_names": ["www.northwind-trading.example", "northwind-trading.example"],
            "site_title": "Northwind Trading",
            "tagline": "Wholesale coffee, tea and dry goods since 1998"
        }
    })
}

async fn created(h: &Harness, path: &str, token: &str, body: Value) -> Resp {
    let r = h.post(path, token, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{path}: {}", r.text());
    r
}

/// Persona, registered version, sensor, farm node and their tokens; no bundle, no decoy.
async fn setup() -> Fx {
    setup_with(false).await
}

/// The bundle store, which can be made to fail.
struct Flaky {
    inner: MemoryObjectStore,
    down: Arc<AtomicBool>,
}

impl ObjectStore for Flaky {
    fn put<'a>(&'a self, data: Bytes) -> BoxFuture<'a, Result<StoredObject, PortError>> {
        self.inner.put(data)
    }
    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        if self.down.load(Ordering::SeqCst) {
            return Box::pin(async { Err(PortError::Unavailable("bucket down".into())) });
        }
        self.inner.get(sha256)
    }
    fn exists<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, Result<bool, PortError>> {
        self.inner.exists(sha256)
    }
}

/// [`setup`]; with `worlds`, on the state store with the world builder.
async fn setup_with(worlds: bool) -> Fx {
    setup_on(worlds, |b| b).await
}

/// [`setup_with`], with ports replaced by `replace`.
async fn setup_on(worlds: bool, replace: impl FnOnce(ApiBuilder) -> ApiBuilder) -> Fx {
    setup_in("fleet", worlds, replace).await
}

/// [`setup_on`], with the profile version on `channel`.
async fn setup_in(
    channel: &str,
    worlds: bool,
    replace: impl FnOnce(ApiBuilder) -> ApiBuilder,
) -> Fx {
    let signer = Arc::new(LocalSigner::generate(&TestEnv::new(common::START, 99)));
    let mut trusted = TrustedKeys::new();
    trusted.insert(signer.key_id(), signer.verifying_key());
    let signing = (
        signer.key_id(),
        hex::encode(signer.verifying_key().to_bytes()),
    );
    let signing_down = Arc::new(AtomicBool::new(false));
    let signer: Arc<dyn Signer> = Arc::new(FlakySigner {
        inner: signer,
        down: signing_down.clone(),
    });
    let h = if worlds {
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 5));
        let backend = Arc::new(StoreBackend::memory(env));
        Harness::build_on(backend.clone(), relaxed(), move |b| {
            let b = backend
                .install_world_engine(
                    b.with_port::<dyn Signer>(signer),
                    rsh_world::Catalog::default(),
                    WorldPolicy::default(),
                )
                .expect("world engine");
            replace(b)
        })
        .await
    } else {
        Harness::build(relaxed(), move |b| {
            replace(b.with_port::<dyn Signer>(signer))
        })
        .await
    };
    let dee = h.token("dee", &["deception"]);
    let files = nginx_files();
    let r = created(&h, "/api/v1/personas", &dee, persona_body(PASSWORD)).await;
    let persona = r.json["id"].as_str().expect("persona id").to_owned();
    common::seed_profile_version(&h, &dee, PROFILE, &manifest_sha(&files), channel).await;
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
        signing,
        dee,
        files,
        persona,
        node,
        sensor: sensor_token,
        signing_down,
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
    deploy_with(fx, json!({})).await
}

/// [`deploy`], with these decoy labels.
async fn deploy_with(fx: &Fx, labels: Value) -> String {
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
               "labels": labels, "lifecycle": "draft"}),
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

async fn register_farm_node(fx: &Fx, name: &str) -> String {
    created(
        &fx.h,
        "/api/v1/farm-nodes",
        &fx.dee,
        json!({"name": name, "max_sessions": 8, "state": "active"}),
    )
    .await;
    let path = format!("/api/v1/farm-nodes/{name}/credentials");
    let r = created(&fx.h, &path, &fx.dee, json!({})).await;
    r.json["token"].as_str().expect("token").to_owned()
}

/// The decoys of the desired state `token` pulls.
async fn pulled_decoys(fx: &Fx, token: &str) -> Vec<String> {
    let r = fx.h.get("/api/v1/nodes/desired-state", token).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let doc: SignedDocument = serde_json::from_value(r.json.clone()).expect("signed document");
    let state: Value = serde_json::from_str(&doc.payload).expect("state");
    state["decoys"]
        .as_array()
        .expect("decoys")
        .iter()
        .map(|d| d["id"].as_str().expect("id").to_owned())
        .collect()
}

#[tokio::test]
async fn a_node_gets_nothing_of_another_node_s_decoys() {
    let mut fx = setup().await;
    let other = register_farm_node(&fx, "farm-2").await;
    upload(&fx, &fx.files).await;
    let decoy = deploy_with(&fx, json!({"rsh.farm-node": "farm-1"})).await;

    let mine = catalogue(&fx).await;
    let persona = mine.personas[0].sha256;
    let release = mine.releases[0].manifest.sha256;
    let file = Sha256Digest::of(&fx.files["profile.yaml"]);
    assert_eq!(pulled_decoys(&fx, &fx.node).await, vec![decoy]);
    for sha in [persona, release, file] {
        assert_eq!(object(&fx, &fx.node, &sha).await.status, StatusCode::OK);
    }

    // A node that was there for the publication, and one registered after it.
    let later = register_farm_node(&fx, "farm-3").await;
    for token in [other, later] {
        assert_eq!(pulled_decoys(&fx, &token).await, Vec::<String>::new());
        let first = std::mem::replace(&mut fx.node, token.clone());
        let theirs = catalogue(&fx).await;
        fx.node = first;
        assert_eq!(theirs.generation, mine.generation);
        assert_eq!(theirs.personas, vec![]);
        assert_eq!(theirs.releases, vec![]);
        for sha in [persona, release, file] {
            let r = object(&fx, &token, &sha).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
        }
    }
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

/// The status every node route answers to `token`: desired state, kill list, catalogue,
/// an object, a report.
async fn node_routes(fx: &Fx, token: &str, object_sha: &Sha256Digest) -> Vec<StatusCode> {
    let mut out = Vec::new();
    for path in [
        "/api/v1/nodes/desired-state".to_owned(),
        "/api/v1/nodes/kill-switches".to_owned(),
        "/api/v1/nodes/catalogue".to_owned(),
        format!("/api/v1/nodes/objects/{}", object_sha.to_hex()),
    ] {
        out.push(fx.h.get(&path, token).await.status);
    }
    let report = json!({"releases": [], "problems": [], "failed": []});
    out.push(
        fx.h.post("/api/v1/nodes/report", token, report)
            .await
            .status,
    );
    out
}

async fn farm_node_token(fx: &Fx) -> String {
    let r = created(
        &fx.h,
        "/api/v1/farm-nodes/farm-1/credentials",
        &fx.dee,
        json!({}),
    )
    .await;
    r.json["token"].as_str().expect("token").to_owned()
}

async fn set_farm_node(fx: &Fx, method: Method, body: Option<Value>) -> Resp {
    let path = "/api/v1/farm-nodes/farm-1";
    let tag = fx.h.get(path, &fx.dee).await.etag();
    fx.h.call_with(method, path, Some(&fx.dee), body, &[("if-match", &tag)])
        .await
}

#[tokio::test]
async fn a_removed_farm_node_s_token_opens_nothing() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    deploy(&fx).await;
    let persona = catalogue(&fx).await.personas[0].sha256;
    let served = vec![
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::NO_CONTENT,
    ];
    assert_eq!(node_routes(&fx, &fx.node, &persona).await, served);

    // Retired: the credential is revoked, and stays revoked when the node comes back.
    let retired = json!({"name": "farm-1", "max_sessions": 8, "state": "retired"});
    let r = set_farm_node(&fx, Method::PUT, Some(retired)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        node_routes(&fx, &fx.node, &persona).await,
        vec![StatusCode::UNAUTHORIZED; 5]
    );
    let active = json!({"name": "farm-1", "max_sessions": 8, "state": "active"});
    let r = set_farm_node(&fx, Method::PUT, Some(active.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        node_routes(&fx, &fx.node, &persona).await,
        vec![StatusCode::UNAUTHORIZED; 5]
    );

    // Deleted: the same, also when a node of the name is registered again.
    let token = farm_node_token(&fx).await;
    assert_eq!(node_routes(&fx, &token, &persona).await, served);
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    assert_eq!(
        node_routes(&fx, &token, &persona).await,
        vec![StatusCode::UNAUTHORIZED; 5]
    );
    created(&fx.h, "/api/v1/farm-nodes", &fx.dee, active).await;
    assert_eq!(
        node_routes(&fx, &token, &persona).await,
        vec![StatusCode::UNAUTHORIZED; 5]
    );

    // A live credential whose node record is gone (lost, or removed by another path) is
    // refused too.
    let token = farm_node_token(&fx).await;
    let repo =
        fx.h.app
            .port::<dyn Repository<Stored<FarmNode>>>()
            .expect("farm nodes");
    let record = repo.get("farm-1").await.expect("read").expect("registered");
    repo.delete("farm-1", record.revision)
        .await
        .expect("delete");
    assert_eq!(
        node_routes(&fx, &token, &persona).await,
        vec![StatusCode::FORBIDDEN; 5]
    );
}

/// The clock of the application's test environment, moving: the node must agree with the
/// dates the control plane puts in what it signs.
struct ScenarioEnv(SystemEnv);

impl Env for ScenarioEnv {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(common::START) + self.0.monotonic()
    }
    fn monotonic(&self) -> Duration {
        self.0.monotonic()
    }
    fn fill_random(&self, buf: &mut [u8]) {
        self.0.fill_random(buf);
    }
}

/// The application over HTTPS on a loopback port, as a node reaches it: TLS in front of the
/// API's own server. Returns the port and the CA's PEM.
async fn over_https(h: &Harness) -> (u16, String) {
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = rcgen::KeyPair::generate().expect("key");
    let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).expect("ca");
    let leaf_key = rcgen::KeyPair::generate().expect("key");
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .expect("params")
        .signed_by(&leaf_key, &ca)
        .expect("leaf");
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .expect("certificate");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));

    let plain = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let api = plain.local_addr().expect("addr");
    let router = h.app.router();
    tokio::spawn(async move {
        let config = relaxed();
        rsh_api::server::serve(plain, router, &config, std::future::pending()).await
    });
    let front = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = front.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = front.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut client) = acceptor.accept(tcp).await else {
                    return;
                };
                let Ok(mut server) = TcpStream::connect(api).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    (port, ca.pem())
}

/// One request to a decoy; the whole answer.
async fn ask(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: web-01.corp.example\r\nConnection: close\r\n\r\n")
        .await
        .expect("send");
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut answer))
        .await
        .expect("an answer in time")
        .expect("read");
    String::from_utf8_lossy(&answer).into_owned()
}

/// Persona, registered release and decoy written through the API; a farm node that has no
/// file of any of them pulls over HTTPS and answers as nginx.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_farm_node_pulls_and_serves_what_the_console_wrote() {
    let fx = setup().await;

    // The release is signed, as a node requires by default.
    let release_key = ed25519_dalek::SigningKey::from_bytes(&[23; 32]);
    let mut files = fx.files.clone();
    let signature = {
        use ed25519_dalek::Signer as _;
        STANDARD.encode(release_key.sign(&files["manifest.yaml"]).to_bytes())
    };
    files.insert(
        "signature.yaml".into(),
        format!("algorithm: ed25519\nkey_id: release-1\nsignature: {signature}\n")
            .into_bytes()
            .into(),
    );
    let r = upload(&fx, &files).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let decoy = deploy(&fx).await;

    let (port, ca_pem) = over_https(&fx.h).await;
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("ca.pem"), ca_pem).expect("ca");
    std::fs::write(dir.path().join("node-token"), &fx.node).expect("token");
    let mut config = NodeConfig::minimal("farm-1");
    config.node.state_dir = Some(dir.path().join("state"));
    config.desired_state.url = Some(format!(
        "https://127.0.0.1:{port}/api/v1/nodes/desired-state"
    ));
    config.desired_state.ca_file = Some(dir.path().join("ca.pem"));
    config.desired_state.token_file = Some(dir.path().join("node-token"));
    config.desired_state.poll_interval_ms = 3_600_000;
    let (id, key) = fx.signing.clone();
    config.desired_state.trusted_keys.insert(id, key);
    config.catalog.bundle_keys.insert(
        "release-1".into(),
        hex::encode(release_key.verifying_key().to_bytes()),
    );
    let decoy_ip: IpAddr = ADDRESS.parse().expect("address");
    config
        .frontend
        .bind_map
        .insert(decoy_ip, IpAddr::from([127, 0, 0, 1]));
    config.frontend.ephemeral_ports = true;
    config.limits.drain_deadline_ms = 2_000;

    let env: Arc<dyn Env> = Arc::new(ScenarioEnv(SystemEnv::new()));
    let mut options = NodeOptions::new(env.clone());
    options.ops = false;
    let node = Node::start(config.clone(), options)
        .await
        .expect("node start");
    let endpoint = Endpoint::tcp(SocketAddr::new(decoy_ip, 8080));
    let addr = node
        .bound(&endpoint)
        .unwrap_or_else(|| panic!("not served: {:?}", node.report()));
    let answer = ask(addr).await;
    assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
    assert!(answer.contains("\r\nServer: nginx/1.30.9\r\n"), "{answer}");

    // The control plane hears which release the decoy runs.
    let health = fx.h.get("/api/v1/fleet/health", &fx.dee).await;
    assert_eq!(health.status, StatusCode::OK, "{}", health.text());
    let farm = health.json["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .find(|n| n["id"] == "farm-1")
        .expect("farm-1")
        .clone();
    let used = &farm["content"]["report"]["releases"][0];
    assert_eq!(used["profile"], PROFILE, "{farm}");
    assert_eq!(used["bundle_sha256"], manifest_sha(&files), "{farm}");
    assert_eq!(used["source"], "delivered", "{farm}");
    assert_eq!(used["decoys"][0], decoy, "{farm}");
    assert_eq!(farm["content"]["report"]["failed"], json!([]), "{farm}");
    assert_eq!(farm["content"]["report"]["problems"], json!([]), "{farm}");

    // The honey password reaches the node's state directory and nothing else.
    assert!(!health.text().contains(PASSWORD));
    let check = rsh_farm::check::check(&config, env).await;
    assert!(check.ok, "{check:?}");
    let check = serde_json::to_string(&check).expect("json");
    assert!(!check.contains(PASSWORD), "{check}");

    // A changed persona rebuilds the decoy.
    let path = format!("/api/v1/personas/{}", fx.persona);
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let mut next = persona_body("Example-Honey-Passw0rd-2");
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
    let report = node.poll_now().await.expect("poll").expect("applied");
    assert_eq!(report.changed, vec![decoy], "{report:?}");
    let addr = node.bound(&endpoint).expect("served");
    assert!(ask(addr).await.starts_with("HTTP/1.1 200 OK\r\n"));
    node.shutdown().await;
}

/// A world written and generated through the API, used by a persona through a content root,
/// is in the node catalogue, and its bytes are the ones the digest names.
/// Asks for the content of the world at `path` and waits for its frozen digest, another one
/// than `previous`.
async fn generate(fx: &Fx, path: &str, previous: Option<&str>) -> String {
    let r =
        fx.h.post(&format!("{path}/content"), &fx.dee, json!({}))
            .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    for _ in 0..600 {
        let r = fx.h.get(path, &fx.dee).await;
        let found = r.json["status"]["generated"]["frozen_sha256"].as_str();
        if let Some(sha) = found
            && previous != Some(sha)
        {
            return sha.to_owned();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no generated content");
}

/// Generates a world, has the persona of the test take content from it and deploys the
/// decoy; returns the decoy, the hash of the frozen world and the path of the world.
async fn deploy_with_world(fx: &Fx) -> (String, String, String) {
    let definition = json!({
        "slug": "northwind", "organisation_name": "Northwind Trading Ltd", "sector": "retail",
        "country": "gb", "seed": 42, "people": 30, "sites": 1,
        "reference_time": "2025-12-01T09:00:00Z"
    });
    let r = created(&fx.h, "/api/v1/worlds", &fx.dee, definition).await;
    let world = format!("/api/v1/worlds/{}", r.json["id"].as_str().expect("id"));
    let generated = generate(fx, &world, None).await;

    let path = format!("/api/v1/personas/{}", fx.persona);
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let mut next = persona_body(PASSWORD);
    next["id"] = json!(fx.persona);
    next["content_roots"] = json!([{"name": "share", "source": "world:northwind/file_trees/all"}]);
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
    (deploy(fx).await, generated, world)
}

#[tokio::test]
async fn a_generated_world_a_persona_uses_reaches_the_nodes() {
    let fx = setup_with(true).await;
    let (_, generated, _) = deploy_with_world(&fx).await;

    let published = catalogue(&fx).await;
    let [entry] = published.worlds.as_slice() else {
        panic!("{published:?}");
    };
    assert_eq!(entry.id, "northwind");
    assert_eq!(entry.sha256.to_hex(), generated);
    let r = object(&fx, &fx.node, &entry.sha256).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(Sha256Digest::of(&r.bytes), entry.sha256);
    assert_eq!(r.bytes.len() as u64, entry.size);
}

#[tokio::test]
async fn an_object_store_outage_does_not_keep_a_decoy_from_being_paused() {
    let down = Arc::new(AtomicBool::new(false));
    let flaky = Flaky {
        inner: MemoryObjectStore::default(),
        down: down.clone(),
    };
    let fx = setup_on(true, move |b| {
        b.with_port::<BundleObjects>(Arc::new(BundleObjects(Arc::new(flaky))))
    })
    .await;
    let (decoy, generated, _) = deploy_with_world(&fx).await;
    let before = desired_generation(&fx).await;

    down.store(true, Ordering::SeqCst);
    let path = format!("/api/v1/decoys/{decoy}");
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let r =
        fx.h.call_with(
            Method::POST,
            &format!("{path}/lifecycle"),
            Some(&fx.dee),
            Some(json!({"state": "paused"})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json.get("publication_error"), None, "{}", r.text());
    assert!(desired_generation(&fx).await > before);
    let published = catalogue(&fx).await;
    assert_eq!(published.generation, desired_generation(&fx).await);
    assert_eq!(
        published.worlds.first().map(|w| w.sha256.to_hex()),
        Some(generated)
    );
}

#[tokio::test]
async fn a_catalogue_that_cannot_be_built_does_not_keep_the_desired_state_back() {
    let records = Arc::new(MemoryRepository::<GeneratedWorld>::new(16));
    let port = records.clone();
    let fx = setup_on(true, move |b| {
        b.with_port::<dyn Repository<GeneratedWorld>>(port)
    })
    .await;
    let definition = json!({
        "slug": "northwind", "organisation_name": "Northwind Trading Ltd", "sector": "retail",
        "country": "gb", "seed": 42, "people": 30, "sites": 1,
        "reference_time": "2025-12-01T09:00:00Z"
    });
    created(&fx.h, "/api/v1/worlds", &fx.dee, definition).await;
    let path = format!("/api/v1/personas/{}", fx.persona);
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let mut next = persona_body(PASSWORD);
    next["id"] = json!(fx.persona);
    next["content_roots"] = json!([{"name": "share", "source": "world:northwind/file_trees/all"}]);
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
    let decoy = deploy(&fx).await;
    let before = catalogue(&fx).await;

    records.set_unavailable(true);
    let path = format!("/api/v1/decoys/{decoy}");
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let r =
        fx.h.call_with(
            Method::POST,
            &format!("{path}/lifecycle"),
            Some(&fx.dee),
            Some(json!({"state": "paused"})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json.get("publication_error"), None, "{}", r.text());
    assert!(desired_generation(&fx).await > before.generation);
    // The node keeps the catalogue it had.
    assert_eq!(catalogue(&fx).await.generation, before.generation);
}

async fn replace_password(fx: &Fx, password: &str) -> Resp {
    let path = format!("/api/v1/personas/{}", fx.persona);
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let mut next = persona_body(password);
    next["id"] = json!(fx.persona);
    fx.h.call_with(
        Method::PUT,
        &path,
        Some(&fx.dee),
        Some(next),
        &[("if-match", &tag)],
    )
    .await
}

/// The persona the node's catalogue names, as the node gets it.
async fn pulled_persona(fx: &Fx) -> (Sha256Digest, Value) {
    let c = catalogue(fx).await;
    let sha = c.personas.first().expect("a persona").sha256;
    let r = object(fx, &fx.node, &sha).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    (sha, serde_json::from_slice(&r.bytes).expect("persona json"))
}

async fn node_pulls_desired(fx: &Fx) {
    let r = fx.h.get("/api/v1/nodes/desired-state", &fx.node).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn a_persona_change_that_cannot_be_published_is_said_kept_available_and_tried_again() {
    const NEXT: &str = "Example-Honey-Passw0rd-2";
    let fx = setup().await;
    assert_eq!(upload(&fx, &fx.files).await.status, StatusCode::OK);
    deploy(&fx).await;
    let (old, _) = pulled_persona(&fx).await;
    let before = desired_generation(&fx).await;

    fx.signing_down.store(true, Ordering::SeqCst);
    let r = replace_password(&fx, NEXT).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    fx.h.contract().check("replacePersona", &r);
    assert!(r.json.get("publication").is_none(), "{}", r.text());
    assert!(r.json["publication_error"].is_string(), "{}", r.text());
    assert_eq!(desired_generation(&fx).await, before);
    // What the node's catalogue names is what it was published with.
    let (sha, persona) = pulled_persona(&fx).await;
    assert_eq!(sha, old);
    assert_eq!(persona["accounts"][0]["password"], PASSWORD);

    // Signing is back. A node's pull publishes what waits, but not at once again.
    fx.signing_down.store(false, Ordering::SeqCst);
    node_pulls_desired(&fx).await;
    assert_eq!(desired_generation(&fx).await, before);
    fx.h.env.advance(Duration::from_secs(31));
    node_pulls_desired(&fx).await;
    assert!(desired_generation(&fx).await > before);
    let (sha, persona) = pulled_persona(&fx).await;
    assert_ne!(sha, old);
    assert_eq!(persona["accounts"][0]["password"], NEXT);
    // Replaced by that publication: the old one is named no more.
    let r = object(&fx, &fx.node, &old).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // Nothing waits: later pulls publish nothing.
    let after = desired_generation(&fx).await;
    fx.h.env.advance(Duration::from_secs(31));
    node_pulls_desired(&fx).await;
    assert_eq!(desired_generation(&fx).await, after);
}

#[tokio::test]
async fn a_persona_replaced_as_its_decoy_is_put_in_service_is_published() {
    let hide_once = Arc::new(AtomicBool::new(false));
    let late = Arc::new(Late {
        inner: MemoryRepository::new(1000),
        hide_once: hide_once.clone(),
    });
    let fx = setup_on(false, move |b| {
        b.with_port::<dyn Repository<Stored<Decoy>>>(late)
    })
    .await;
    assert_eq!(upload(&fx, &fx.files).await.status, StatusCode::OK);
    deploy(&fx).await;
    let (old, _) = pulled_persona(&fx).await;

    // The deployment is not seen by the check that comes before the write.
    hide_once.store(true, Ordering::SeqCst);
    let r = replace_password(&fx, "Example-Honey-Passw0rd-2").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.json["publication"].is_object(), "{}", r.text());
    assert!(r.json.get("publication_error").is_none(), "{}", r.text());
    assert_ne!(pulled_persona(&fx).await.0, old);
}

/// The decoy store, whose next scan can be made to find nothing: a deployment that happens
/// between a check and the write that follows it.
struct Late {
    inner: MemoryRepository<Stored<Decoy>>,
    hide_once: Arc<AtomicBool>,
}

impl Repository<Stored<Decoy>> for Late {
    fn get<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Versioned<Stored<Decoy>>>, StoreError>> {
        self.inner.get(id)
    }
    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Keyed<Stored<Decoy>>>, StoreError>> {
        self.inner.list(query)
    }
    fn insert<'a>(
        &'a self,
        id: &'a str,
        value: Stored<Decoy>,
    ) -> BoxFuture<'a, Result<Versioned<Stored<Decoy>>, StoreError>> {
        self.inner.insert(id, value)
    }
    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        value: Stored<Decoy>,
    ) -> BoxFuture<'a, Result<Versioned<Stored<Decoy>>, StoreError>> {
        self.inner.update(id, expected, value)
    }
    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.delete(id, expected)
    }
    fn scan<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<Keyed<Stored<Decoy>>>, StoreError>> {
        if self.hide_once.swap(false, Ordering::SeqCst) {
            return Box::pin(async { Ok(Vec::new()) });
        }
        self.inner.scan(limit)
    }
}

#[tokio::test]
async fn a_world_generated_again_goes_to_the_nodes_at_their_next_pull() {
    let fx = setup_with(true).await;
    let (_, first, world) = deploy_with_world(&fx).await;
    node_pulls_desired(&fx).await;
    let named = |c: NodeCatalogue| c.worlds.first().map(|w| w.sha256.to_hex());
    assert_eq!(named(catalogue(&fx).await), Some(first.clone()));

    let r = fx.h.get(&world, &fx.dee).await;
    let tag = r.etag();
    let definition = json!({
        "id": r.json["id"], "slug": "northwind", "organisation_name": "Northwind Trading Ltd",
        "sector": "retail", "country": "gb", "seed": 43, "people": 30, "sites": 1,
        "reference_time": "2025-12-01T09:00:00Z"
    });
    let r =
        fx.h.call_with(
            Method::PUT,
            &world,
            Some(&fx.dee),
            Some(definition),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let second = generate(&fx, &world, Some(&first)).await;
    // Nothing else changed: the node's next pull carries the new world.
    node_pulls_desired(&fx).await;
    assert_eq!(named(catalogue(&fx).await), Some(second));
}

#[tokio::test]
async fn a_frozen_world_with_error_findings_is_not_delivered() {
    // The records the API reads are the test's own: the builder writes elsewhere.
    let records = Arc::new(MemoryRepository::<GeneratedWorld>::new(16));
    let port = records.clone();
    let fx = setup_on(true, move |b| {
        b.with_port::<dyn Repository<GeneratedWorld>>(port)
    })
    .await;
    let definition = json!({
        "slug": "northwind", "organisation_name": "Northwind Trading Ltd", "sector": "retail",
        "country": "gb", "seed": 42, "people": 30, "sites": 1,
        "reference_time": "2025-12-01T09:00:00Z"
    });
    let r = created(&fx.h, "/api/v1/worlds", &fx.dee, definition).await;
    let world = r.json["id"].as_str().expect("id").to_owned();
    let path = format!("/api/v1/personas/{}", fx.persona);
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let mut next = persona_body(PASSWORD);
    next["id"] = json!(fx.persona);
    next["content_roots"] = json!([{"name": "share", "source": "world:northwind/file_trees/all"}]);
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
    deploy(&fx).await;
    let generated = |findings: Value| {
        serde_json::from_value::<GeneratedWorld>(json!({
            "world": world, "world_revision": 1, "job": "cjb_01h455vb4pex5vsknk084sn02q",
            "frozen_sha256": Sha256Digest::of(b"frozen").to_hex(), "frozen_bytes": 6,
            "generated_at": "2025-12-01T09:00:00Z", "findings": findings,
        }))
        .expect("record")
    };
    let publish = || async {
        let r =
            fx.h.post("/api/v1/desired-state/publish", &fx.dee, json!({}))
                .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        catalogue(&fx).await.worlds
    };
    let stored = records
        .insert(&world, generated(json!([])))
        .await
        .expect("write");
    assert_eq!(publish().await.len(), 1);
    let finding = json!([{"rule": "deny_listed", "severity": "error", "path": "people.0",
                          "message": "a real name"}]);
    records
        .update(&world, stored.revision, generated(finding))
        .await
        .expect("write");
    assert!(publish().await.is_empty());
}

const WHY: &str = "rsh.development-releases";

fn farm_1(labels: Value) -> Value {
    json!({"name": "farm-1", "max_sessions": 8, "state": "active", "labels": labels})
}

/// How many releases the node's catalogue names after its next pull.
async fn releases_after_a_pull(fx: &Fx) -> usize {
    node_pulls_desired(fx).await;
    catalogue(fx).await.releases.len()
}

#[tokio::test]
async fn a_version_in_development_reaches_only_a_farm_node_set_to_take_it() {
    let fx = setup_in("development", false, |b| b).await;
    deploy(&fx).await;
    let r = upload(&fx, &fx.files).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let said = r.json["publication_error"].as_str().expect("said");
    assert!(said.contains(WHY), "{said}");
    assert_eq!(releases_after_a_pull(&fx).await, 0);
    let manifest = Sha256Digest::of(&fx.files["manifest.yaml"]);
    let r = object(&fx, &fx.node, &manifest).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    // The choice needs its reason.
    let r = set_farm_node(&fx, Method::PUT, Some(farm_1(json!({WHY: " "})))).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let reason = "CHG-7: rehearsal on a lab node";
    let r = set_farm_node(&fx, Method::PUT, Some(farm_1(json!({WHY: reason})))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(releases_after_a_pull(&fx).await, 1);
    let r = object(&fx, &fx.node, &manifest).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = fx.h.get("/api/v1/fleet/health", &fx.dee).await;
    assert!(r.text().contains(reason), "{}", r.text());
    let r = upload(&fx, &fx.files).await;
    assert!(r.json.get("publication_error").is_none(), "{}", r.text());

    let r = set_farm_node(&fx, Method::PUT, Some(farm_1(json!({})))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(releases_after_a_pull(&fx).await, 0);
}

#[tokio::test]
async fn a_promoted_or_withdrawn_version_reaches_the_nodes_at_their_next_pull() {
    let fx = setup_in("development", false, |b| b).await;
    deploy(&fx).await;
    assert_eq!(upload(&fx, &fx.files).await.status, StatusCode::OK);
    assert_eq!(releases_after_a_pull(&fx).await, 0);

    let version = format!("/api/v1/profile-versions/{PROFILE}");
    let promote = format!("{version}/promote");
    let dan = fx.h.token("dan", &["deception"]);
    let tag = fx.h.get(&version, &fx.dee).await.etag();
    let body = json!({"channel": "canary", "override": {"reason": "CHG-8: not gated yet"}});
    let r =
        fx.h.call_with(
            Method::POST,
            &promote,
            Some(&fx.dee),
            Some(body),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let request = r.json["gate_override"]["id"].clone();
    let tag = fx.h.get(&version, &fx.dee).await.etag();
    let body = json!({"channel": "canary", "override": {"request": request}});
    let r =
        fx.h.call_with(
            Method::POST,
            &promote,
            Some(&dan),
            Some(body),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(releases_after_a_pull(&fx).await, 1);

    let found = fx.h.get(&version, &fx.dee).await;
    let mut next = found.json["spec"].clone();
    next["channel"] = json!("withdrawn");
    let r =
        fx.h.call_with(
            Method::PUT,
            &version,
            Some(&fx.dee),
            Some(next),
            &[("if-match", &found.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(releases_after_a_pull(&fx).await, 0);
}

async fn farm_health(fx: &Fx) -> Value {
    let r = fx.h.get("/api/v1/fleet/health", &fx.dee).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    fx.h.contract().check("getFleetHealth", &r);
    r.json["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .find(|n| n["id"] == "farm-1")
        .expect("farm-1")
        .clone()
}

#[tokio::test]
async fn health_compares_a_node_report_with_what_the_node_was_published() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    let decoy = deploy(&fx).await;
    let release = |sha: &str, decoys: Value| {
        json!([{"profile": PROFILE, "bundle_sha256": sha, "source": "delivered",
                "decoys": decoys}])
    };
    let published = manifest_sha(&fx.files);
    let other = Sha256Digest::of(b"another bundle").to_hex();
    let stranger = "dcy_01h455vb4pex5vsknk084sn02q";
    let send = |releases: Value, problems: Value| {
        let fx = &fx;
        async move {
            let report = json!({"releases": releases, "problems": problems, "failed": []});
            let r = fx.h.post("/api/v1/nodes/report", &fx.node, report).await;
            assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
            farm_health(fx).await
        }
    };
    let reasons = |row: &Value| row["reasons"].to_string();

    // What it was published: nothing to say beyond the missing telemetry.
    let row = send(release(&published, json!([decoy])), json!([])).await;
    assert_eq!(row["status"], "unknown", "{row}");
    assert_eq!(row["content_age_seconds"], 0, "{row}");

    let row = send(release(&other, json!([decoy])), json!([])).await;
    assert_eq!(row["status"], "lagging", "{row}");
    assert!(reasons(&row).contains("another bundle of"), "{row}");

    let row = send(release(&published, json!([decoy, stranger])), json!([])).await;
    assert_eq!(row["status"], "lagging", "{row}");
    assert!(reasons(&row).contains("1 decoys it was not given"), "{row}");

    // A refused release alone, with nothing failed, is enough.
    let problem = json!([{"kind": "release", "name": PROFILE, "code": "bad_signature"}]);
    let row = send(release(&published, json!([decoy])), problem).await;
    assert_eq!(row["status"], "lagging", "{row}");
    assert!(reasons(&row).contains("bad_signature"), "{row}");

    // An old report is shown as old.
    let row = send(release(&published, json!([decoy])), json!([])).await;
    assert_eq!(row["status"], "unknown", "{row}");
    fx.h.env.advance(Duration::from_secs(25 * 60));
    let row = farm_health(&fx).await;
    assert_eq!(row["status"], "lagging", "{row}");
    assert_eq!(row["content_age_seconds"], 25 * 60, "{row}");
    assert!(reasons(&row).contains("25 minutes old"), "{row}");
}

#[tokio::test]
async fn a_node_report_is_audited_only_when_it_changes() {
    let fx = setup().await;
    let report = |generation: u64| json!({"desired_generation": generation, "releases": [], "problems": [], "failed": []});
    let post = |generation: u64| {
        let fx = &fx;
        async move {
            let r =
                fx.h.post("/api/v1/nodes/report", &fx.node, report(generation))
                    .await;
            assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
            farm_health(fx).await["content"]["reported_at"].clone()
        }
    };
    let audited = || {
        fx.h.audit
            .records()
            .iter()
            .filter(|r| r.action == "nodes.content.report")
            .count()
    };
    let first = post(1).await;
    assert_eq!(audited(), 1);
    fx.h.env.advance(Duration::from_secs(5));
    assert_eq!(post(1).await, first);
    fx.h.env.advance(Duration::from_secs(120));
    // Seen again: the time moves, nothing changed to record.
    assert_ne!(post(1).await, first);
    assert_eq!(audited(), 1);
    post(2).await;
    assert_eq!(audited(), 2);
}
