//! What a farm node pulls besides the desired state: the catalogue, the objects it names, the
//! bundle an operator uploads and the report a node sends back. The bundle is the shipped
//! `nginx-1.30.9` one.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{Method, StatusCode};
use rsh_base::{BoxFuture, Env, SystemEnv, TestEnv};
use rsh_core::fleet::catalogue::{CATALOGUE_KIND, NodeCatalogue};
use rsh_core::fleet::signing::{SignedDocument, TrustedKeys};
use rsh_core::fleet::{Decoy, FarmNode};
use rsh_core::persona::Persona;
use rsh_core::ports::memory::MemoryObjectStore;
use rsh_core::ports::{ObjectStore, PortError, StoredObject};
use rsh_core::{Sha256Digest, Timestamp};
use rsh_farm::config::NodeConfig;
use rsh_farm::frontend::Endpoint;
use rsh_farm::node::{Node, NodeOptions};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use rsh_api::app::ApiBuilder;
use rsh_api::auth::node::NodeCredentialRecord;
use rsh_api::backend::StoreBackend;
use rsh_api::config::ApiConfig;
use rsh_api::list::{ListQuery, PageOut};
use rsh_api::modules::fleet::delivery::BundleObjects;
use rsh_api::modules::fleet::model::{
    FarmLeaving, LocalSigner, PendingPublication, SignError, Signer,
};
use rsh_api::modules::fleet::state::DESIRED_KEY;
use rsh_api::modules::honeytokens::model::{
    DevMinter, MintError, MintRequest, Minted, TokenDescriptor, TokenMinter,
};
use rsh_api::modules::shared::Stored;
use rsh_api::modules::world::engine::spec_of;
use rsh_api::modules::world::model::{GeneratedWorld, WorldDefinition};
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
    /// Makes every signature wait while set.
    signing_held: Arc<AtomicBool>,
}

/// The signer, which can be made to fail or to take its time.
struct FlakySigner {
    inner: Arc<LocalSigner>,
    down: Arc<AtomicBool>,
    held: Arc<AtomicBool>,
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
        Box::pin(async move {
            while self.held.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            self.inner.sign(kind, payload).await
        })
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
    setup_catalogued(channel, worlds.then(rsh_world::Catalog::default), replace).await
}

/// [`setup_in`]; with `catalogue`, on the state store with the world builder over it.
async fn setup_catalogued(
    channel: &str,
    catalogue: Option<rsh_world::Catalog>,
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
    let signing_held = Arc::new(AtomicBool::new(false));
    let signer: Arc<dyn Signer> = Arc::new(FlakySigner {
        inner: signer,
        down: signing_down.clone(),
        held: signing_held.clone(),
    });
    let h = if let Some(catalogue) = catalogue {
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 5));
        let backend = Arc::new(StoreBackend::memory(env));
        Harness::build_on(backend.clone(), relaxed(), move |b| {
            let b = backend
                .install_world_engine(
                    b.with_port::<dyn Signer>(signer),
                    catalogue,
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
        signing_held,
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
    // It is told which node the documents are for, and of no other farm node.
    let told = state_of(&fx, &fx.node).await;
    assert_eq!(told["audience"], "farm-1", "{told}");
    assert_eq!(
        told["farm_nodes"].as_array().map(Vec::len),
        Some(1),
        "{told}"
    );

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

/// Engages a global kill switch and returns it.
async fn engage_global(fx: &Fx) -> Value {
    let ann = fx.h.token("ann", &["analyst"]);
    let body = json!({"scope": "global", "reason": "INC-1 containment"});
    created(&fx.h, "/api/v1/kill-switches", &ann, body)
        .await
        .json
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

/// The payload of the signed document `path` serves `token`.
async fn pulled(fx: &Fx, token: &str, path: &str) -> Value {
    let r = fx.h.get(path, token).await;
    assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text());
    let doc: SignedDocument = serde_json::from_value(r.json.clone()).expect("signed document");
    serde_json::from_str(&doc.payload).expect("payload")
}

async fn state_of(fx: &Fx, token: &str) -> Value {
    pulled(fx, token, "/api/v1/nodes/desired-state").await
}

/// What a node sends once it applied `generation` and runs nothing.
async fn says_it_stopped(fx: &Fx, token: &str, generation: u64) {
    let report = json!({"desired_generation": generation, "releases": [], "problems": [],
                        "failed": []});
    let r = fx.h.post("/api/v1/nodes/report", token, report).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
}

/// A kill-list poll that says the list is applied.
async fn says_its_list_is_applied(fx: &Fx, token: &str) -> StatusCode {
    fx.h.call_with(
        Method::GET,
        "/api/v1/nodes/kill-switches",
        Some(token),
        None,
        &[("rsh-kill-generation", "1"), ("rsh-kill-status", "applied")],
    )
    .await
    .status
}

/// Every row of fleet health for farm node `farm-1`.
async fn farm_rows(fx: &Fx) -> Vec<Value> {
    let r = fx.h.get("/api/v1/fleet/health", &fx.dee).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    fx.h.contract().check("getFleetHealth", &r);
    r.json["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .filter(|n| n["id"] == "farm-1")
        .cloned()
        .collect()
}

#[tokio::test]
async fn a_removed_farm_node_is_told_to_stop_and_only_then_loses_its_token() {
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
    let before = desired_generation(&fx).await;

    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    // Told at once: itself, down, and nothing to serve; the kill list still; no object.
    let told = state_of(&fx, &fx.node).await;
    let generation = told["generation"].as_u64().expect("generation");
    assert!(generation > before, "{told}");
    assert_eq!(told["audience"], "farm-1", "{told}");
    assert!(
        told["decoys"].as_array().is_none_or(Vec::is_empty),
        "{told}"
    );
    assert_eq!(told["farm_nodes"][0]["state"], "down", "{told}");
    assert_eq!(
        told["farm_nodes"].as_array().map(Vec::len),
        Some(1),
        "{told}"
    );
    let catalogue = pulled(&fx, &fx.node, "/api/v1/nodes/catalogue").await;
    assert_eq!(catalogue["audience"], "farm-1", "{catalogue}");
    assert_eq!(catalogue["releases"], json!([]), "{catalogue}");
    assert_eq!(catalogue["personas"], json!([]), "{catalogue}");
    let after_delete = node_routes(&fx, &fx.node, &persona).await;
    let mut expected = served.clone();
    expected[3] = StatusCode::NOT_FOUND;
    assert_eq!(after_delete, expected);
    // Sensors see it down.
    let seen = state_of(&fx, &fx.sensor).await;
    assert_eq!(seen["farm_nodes"][0]["name"], "farm-1", "{seen}");
    assert_eq!(seen["farm_nodes"][0]["state"], "down", "{seen}");
    // Its token cannot be rotated into one nothing binds.
    let credentials = fx.h.get("/api/v1/node-credentials", &fx.dee).await;
    let own = credentials.json["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|c| c["node"]["kind"] == "farm_node")
        .expect("farm credential")
        .clone();
    let rotate = format!(
        "/api/v1/node-credentials/{}/rotate",
        own["id"].as_str().expect("id")
    );
    let r =
        fx.h.call_with(
            Method::POST,
            &rotate,
            Some(&fx.dee),
            Some(json!({})),
            &[("if-match", own["etag"].as_str().expect("etag"))],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());

    // Shown as leaving, however long it says nothing.
    fx.h.env.advance(Duration::from_secs(3600));
    let rows = farm_rows(&fx).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["leaving"], true, "{rows:?}");
    assert_eq!(rows[0]["status"], "stale", "{rows:?}");
    let switch = engage_global(&fx).await;
    let listed: Vec<&Value> = switch["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .filter(|n| n["node"] == "farm_node:farm-1")
        .collect();
    assert_eq!(listed.len(), 1, "{switch}");
    assert_eq!(listed[0]["leaving"], true, "{switch}");

    // The name is used again: the new node is not stopped by the old record, and shows
    // nothing of the old one's reports.
    created(&fx.h, "/api/v1/farm-nodes", &fx.dee, farm_1(json!({}))).await;
    let new = farm_node_token(&fx).await;
    let given = state_of(&fx, &new).await;
    assert_ne!(given["farm_nodes"][0]["state"], "retired", "{given}");
    let publish =
        fx.h.post("/api/v1/desired-state/publish", &fx.dee, json!({}))
            .await;
    assert_eq!(publish.status, StatusCode::CREATED, "{}", publish.text());
    let given = state_of(&fx, &new).await;
    // (The global switch keeps every node down; the old record would have no decoy either.)
    assert!(
        !given["decoys"].as_array().expect("decoys").is_empty(),
        "{given}"
    );
    let old = state_of(&fx, &fx.node).await;
    assert!(old["decoys"].as_array().is_none_or(Vec::is_empty), "{old}");
    let rows = farm_rows(&fx).await;
    let fresh = rows
        .iter()
        .find(|r| r.get("leaving").is_none())
        .expect("the new node");
    assert_eq!(fresh.get("content"), None, "{fresh}");

    // Half of what is awaited revokes nothing.
    let generation = old["generation"].as_u64().expect("generation");
    says_it_stopped(&fx, &fx.node, generation).await;
    assert_eq!(state_of(&fx, &fx.node).await["audience"], "farm-1");
    // With its kill list applied too, the old token is revoked; the new one is untouched.
    assert_eq!(
        says_its_list_is_applied(&fx, &fx.node).await,
        StatusCode::OK
    );
    assert_eq!(
        node_routes(&fx, &fx.node, &persona).await,
        vec![StatusCode::UNAUTHORIZED; 5]
    );
    let rows = farm_rows(&fx).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].get("leaving"), None, "{rows:?}");
    assert!(
        !state_of(&fx, &new).await["decoys"]
            .as_array()
            .expect("decoys")
            .is_empty()
    );
}

#[tokio::test]
async fn a_retired_farm_node_is_told_to_stop_and_can_be_brought_back() {
    let mut fx = setup().await;
    upload(&fx, &fx.files).await;
    deploy(&fx).await;
    let persona = catalogue(&fx).await.personas[0].sha256;
    assert!(
        !state_of(&fx, &fx.node).await["decoys"]
            .as_array()
            .expect("decoys")
            .is_empty()
    );

    // Any change of state is published at once.
    let draining = json!({"name": "farm-1", "max_sessions": 8, "state": "draining"});
    let r = set_farm_node(&fx, Method::PUT, Some(draining)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        state_of(&fx, &fx.node).await["farm_nodes"][0]["state"],
        "draining"
    );

    let retired = json!({"name": "farm-1", "max_sessions": 8, "state": "retired"});
    let r = set_farm_node(&fx, Method::PUT, Some(retired.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let told = state_of(&fx, &fx.node).await;
    assert_eq!(told["farm_nodes"][0]["state"], "down", "{told}");
    assert!(
        told["decoys"].as_array().is_none_or(Vec::is_empty),
        "{told}"
    );
    assert_eq!(farm_rows(&fx).await[0]["leaving"], true);

    // Undone before it stopped: it is a node of the fleet again, with the same token.
    let active = json!({"name": "farm-1", "max_sessions": 8, "state": "active"});
    let r = set_farm_node(&fx, Method::PUT, Some(active)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let back = state_of(&fx, &fx.node).await;
    assert!(
        !back["decoys"].as_array().expect("decoys").is_empty(),
        "{back}"
    );
    assert_eq!(farm_rows(&fx).await[0].get("leaving"), None);

    // A dead or captured machine is not waited for.
    let r = set_farm_node(&fx, Method::PUT, Some(retired)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let credentials = fx.h.get("/api/v1/node-credentials", &fx.dee).await;
    let own = credentials.json["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|c| c["node"]["kind"] == "farm_node")
        .expect("farm credential")
        .clone();
    let path = format!(
        "/api/v1/node-credentials/{}",
        own["id"].as_str().expect("id")
    );
    let r =
        fx.h.call_with(
            Method::DELETE,
            &path,
            Some(&fx.dee),
            None,
            &[("if-match", own["etag"].as_str().expect("etag"))],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    // The machine was heard moments ago: it can still serve until its last kill list is too
    // old, so it stays listed, and what is left to do is said.
    let rows = farm_rows(&fx).await;
    assert_eq!(rows[0]["leaving"], true, "{rows:?}");
    assert!(
        rows[0]["reasons"]
            .to_string()
            .contains("is revoked or expired"),
        "{rows:?}"
    );
    fx.h.env.advance(Duration::from_secs(24 * 3600 + 1));
    fx.dee = fx.h.token("dee", &["deception"]);
    assert!(farm_rows(&fx).await.is_empty());

    // A token issued to a retired node opens the kill list and nothing else.
    let issued = farm_node_token(&fx).await;
    let mut expected = vec![StatusCode::FORBIDDEN; 5];
    expected[1] = StatusCode::OK;
    assert_eq!(node_routes(&fx, &issued, &persona).await, expected);
}

#[tokio::test]
async fn nothing_but_a_signed_document_stops_a_farm_node() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    deploy(&fx).await;
    let persona = catalogue(&fx).await.personas[0].sha256;
    // A credential that was never used holds nothing: a removal revokes it at once.
    let unused = farm_node_token(&fx).await;
    assert!(
        !state_of(&fx, &fx.node).await["decoys"]
            .as_array()
            .expect("decoys")
            .is_empty()
    );

    // The node's record is lost (or the API restored without it): nothing says stop. It is
    // refused, which changes nothing on it, and the kill list still reaches it.
    let repo =
        fx.h.app
            .port::<dyn Repository<Stored<FarmNode>>>()
            .expect("farm nodes");
    let record = repo.get("farm-1").await.expect("read").expect("registered");
    repo.delete("farm-1", record.revision)
        .await
        .expect("delete");
    let mut expected = vec![StatusCode::FORBIDDEN; 5];
    expected[1] = StatusCode::OK;
    assert_eq!(node_routes(&fx, &fx.node, &persona).await, expected);

    created(&fx.h, "/api/v1/farm-nodes", &fx.dee, farm_1(json!({}))).await;
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    assert_eq!(
        node_routes(&fx, &unused, &persona).await,
        vec![StatusCode::UNAUTHORIZED; 5]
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
    let request = b"GET / HTTP/1.1\r\nHost: web-01.corp.example\r\nConnection: close\r\n\r\n";
    ask_raw(addr, request).await
}

async fn ask_raw(addr: SocketAddr, request: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(request).await.expect("send");
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut answer))
        .await
        .expect("an answer in time")
        .expect("read");
    String::from_utf8_lossy(&answer).into_owned()
}

/// Whether the decoy at `addr` still serves a page.
async fn answers(addr: SocketAddr) -> bool {
    let asked = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        s.write_all(b"GET / HTTP/1.1\r\nHost: web-01.corp.example\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut answer = Vec::new();
        s.read_to_end(&mut answer).await.ok()?;
        Some(answer.starts_with(b"HTTP/1.1 200 OK"))
    };
    tokio::time::timeout(Duration::from_secs(2), asked)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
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
    // Without a Host, nginx redirects to its own address: the decoy's, which no persona gives.
    let answer = ask_raw(addr, b"GET /downloads HTTP/1.0\r\n\r\n").await;
    let location = format!("\r\nLocation: http://{ADDRESS}/downloads/\r\n");
    assert!(answer.contains(&location), "{answer}");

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

/// A real node that is deleted still obeys a kill switch, drains, says so and only then loses
/// its token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_farm_node_still_obeys_a_switch_and_leaves() {
    let fx = setup().await;
    // Unsigned here: the node is told to take it.
    assert_eq!(upload(&fx, &fx.files).await.status, StatusCode::OK);
    deploy(&fx).await;
    let persona = catalogue(&fx).await.personas[0].sha256;
    let other = register_farm_node(&fx, "farm-2").await;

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
    // The desired state is pulled only when the test says: the switch must travel alone.
    config.desired_state.poll_interval_ms = 3_600_000;
    let (id, key) = fx.signing.clone();
    config.desired_state.trusted_keys.insert(id, key);
    config.catalog.require_bundle_signature = false;
    config.safety.kill_list = Some(rsh_farm::config::KillListSection {
        poll_interval_ms: Some(100),
        ..Default::default()
    });
    let decoy_ip: IpAddr = ADDRESS.parse().expect("address");
    config
        .frontend
        .bind_map
        .insert(decoy_ip, IpAddr::from([127, 0, 0, 1]));
    config.frontend.ephemeral_ports = true;
    config.limits.drain_deadline_ms = 2_000;
    let env: Arc<dyn Env> = Arc::new(ScenarioEnv(SystemEnv::new()));
    let mut options = NodeOptions::new(env);
    options.ops = false;
    let node = Node::start(config, options).await.expect("node start");
    let endpoint = Endpoint::tcp(SocketAddr::new(decoy_ip, 8080));
    let addr = node
        .bound(&endpoint)
        .unwrap_or_else(|| panic!("not served: {:?}", node.report()));
    assert!(ask(addr).await.starts_with("HTTP/1.1 200 OK\r\n"));

    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    engage_global(&fx).await;
    let closed = async {
        while answers(addr).await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), closed)
        .await
        .expect("the switch closes the port of a deleted node");

    // It takes what it is told, drains, reports, and is revoked.
    let report = node.poll_now().await.expect("poll").expect("applied");
    assert!(report.node_stopped, "{report:?}");
    let revoked = async {
        loop {
            let r = fx.h.get("/api/v1/node-credentials", &fx.dee).await;
            let gone = r.json["items"]
                .as_array()
                .expect("items")
                .iter()
                .any(|c| c["node"]["name"] == "farm-1" && c.get("revoked_at").is_some());
            if gone {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), revoked)
        .await
        .expect("the credential of a node that stopped is revoked");
    let r = fx.h.get("/api/v1/nodes/desired-state", &fx.node).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    // Refused, the node stays stopped; the others are served as before.
    let _ = node.poll_now().await;
    assert!(!answers(addr).await);
    let routes = node_routes(&fx, &other, &persona).await;
    assert!(
        routes.iter().take(3).all(|s| *s == StatusCode::OK),
        "{routes:?}"
    );
    node.shutdown().await;
}

/// The configuration of a real node `farm-1` that pulls from `fx` over HTTPS, with its files
/// under `dir`. The desired state is pulled only when the test says.
async fn scenario_config(fx: &Fx, dir: &std::path::Path) -> NodeConfig {
    let (port, ca_pem) = over_https(&fx.h).await;
    std::fs::write(dir.join("ca.pem"), ca_pem).expect("ca");
    std::fs::write(dir.join("node-token"), &fx.node).expect("token");
    let mut config = NodeConfig::minimal("farm-1");
    config.node.state_dir = Some(dir.join("state"));
    config.desired_state.url = Some(format!(
        "https://127.0.0.1:{port}/api/v1/nodes/desired-state"
    ));
    config.desired_state.ca_file = Some(dir.join("ca.pem"));
    config.desired_state.token_file = Some(dir.join("node-token"));
    config.desired_state.poll_interval_ms = 3_600_000;
    let (id, key) = fx.signing.clone();
    config.desired_state.trusted_keys.insert(id, key);
    config.catalog.require_bundle_signature = false;
    config.safety.kill_list = Some(rsh_farm::config::KillListSection {
        poll_interval_ms: Some(100),
        ..Default::default()
    });
    let decoy_ip: IpAddr = ADDRESS.parse().expect("address");
    config
        .frontend
        .bind_map
        .insert(decoy_ip, IpAddr::from([127, 0, 0, 1]));
    config.frontend.ephemeral_ports = true;
    config.limits.drain_deadline_ms = 2_000;
    config
}

/// Starts a node. A node shut down in this same process may still have a task that lets go of
/// its event spool a moment later (a process that ended has none): wait for that.
async fn scenario_node(config: &NodeConfig) -> rsh_farm::node::NodeHandle {
    let started = tokio::time::Instant::now();
    loop {
        let env: Arc<dyn Env> = Arc::new(ScenarioEnv(SystemEnv::new()));
        let mut options = NodeOptions::new(env);
        options.ops = false;
        match Node::start(config.clone(), options).await {
            Ok(node) => return node,
            Err(e)
                if e.to_string().contains("is in use")
                    && started.elapsed() < Duration::from_secs(10) =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("node start: {e}"),
        }
    }
}

/// Whether the node's decoy answers a page now.
async fn serves(node: &rsh_farm::node::NodeHandle) -> bool {
    let decoy_ip: IpAddr = ADDRESS.parse().expect("address");
    let endpoint = Endpoint::tcp(SocketAddr::new(decoy_ip, 8080));
    match node.bound(&endpoint) {
        Some(addr) => answers(addr).await,
        None => false,
    }
}

/// Whether the credential of `farm-1` is revoked.
async fn farm_1_revoked(fx: &Fx) -> bool {
    let r = fx.h.get("/api/v1/node-credentials", &fx.dee).await;
    r.json["items"]
        .as_array()
        .expect("items")
        .iter()
        .any(|c| c["node"]["name"] == "farm-1" && c.get("revoked_at").is_some())
}

/// A directory that refuses new files until dropped or [`Locked::unlock`]ed.
#[cfg(unix)]
struct Locked(PathBuf);

#[cfg(unix)]
impl Locked {
    /// `None` when permissions do not bind this user (root).
    fn lock(dir: PathBuf) -> Option<Self> {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).expect("lock");
        let locked = Self(dir);
        std::fs::write(locked.0.join("probe"), b"x")
            .is_err()
            .then_some(locked)
    }

    fn unlock(&self) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700)).expect("unlock");
    }
}

#[cfg(unix)]
impl Drop for Locked {
    fn drop(&mut self) {
        self.unlock();
    }
}

/// A node that could not store the stop does not say it stopped: it keeps its token, is told
/// again after a restart, and leaves once the stop is on its disk.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_farm_node_says_it_stopped_only_once_that_survives_a_restart() {
    let fx = setup().await;
    assert_eq!(upload(&fx, &fx.files).await.status, StatusCode::OK);
    deploy(&fx).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let config = scenario_config(&fx, dir.path()).await;
    let node = scenario_node(&config).await;
    assert!(serves(&node).await, "{:?}", node.report());
    let served = desired_generation(&fx).await;

    let Some(state) = Locked::lock(dir.path().join("state")) else {
        eprintln!("skipped: permissions do not bind this user");
        node.shutdown().await;
        return;
    };
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    engage_global(&fx).await;
    let report = node.poll_now().await.expect("poll").expect("applied");
    assert!(report.node_stopped, "{report:?}");
    assert!(!serves(&node).await);
    // It says what it applies and what it could not keep, and goes on saying it.
    for _ in 0..3 {
        let _ = node.poll_now().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(!farm_1_revoked(&fx).await, "the stop is not on its disk");
    let rows = farm_rows(&fx).await;
    let row = rows.iter().find(|n| n["leaving"] == true).expect("leaving");
    let report = &row["content"]["report"];
    assert_eq!(report["desired_generation"], served, "{row}");
    assert_eq!(
        report["desired_state_problems"],
        json!(["not_stored"]),
        "{row}"
    );
    let reasons = row["reasons"].to_string();
    assert!(reasons.contains("(not_stored)"), "{reasons}");
    assert!(
        reasons.contains("could not store its kill list"),
        "{reasons}"
    );
    // The same as members: what the console reads instead of the sentences.
    assert_eq!(row["kill_list_status"], "unsaved", "{row}");
    assert!(row.get("removal_unrecorded").is_none(), "{row}");

    // Restarted with the disk as it is: it holds what it held, so it is told to stop again.
    node.shutdown().await;
    let node = scenario_node(&config).await;
    let stopped = async {
        while serves(&node).await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), stopped)
        .await
        .expect("a node with a token is told to stop again");
    let _ = node.poll_now().await;
    assert!(!farm_1_revoked(&fx).await);

    // The disk takes writes again: stored, said, revoked.
    state.unlock();
    let left = async {
        while !farm_1_revoked(&fx).await {
            let _ = node.poll_now().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(20), left)
        .await
        .expect("a stop that is stored revokes the credential");
    node.shutdown().await;

    // And the stop is what a restart finds.
    let node = scenario_node(&config).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!serves(&node).await, "{:?}", node.report());
    node.shutdown().await;
}

/// A node that takes nothing it is given says so, and the console says why and what to do:
/// a wrong `node.name` (with and without delivery) or a key that does not sign.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_refuses_its_documents_is_seen_refusing() {
    let fx = setup().await;
    assert_eq!(upload(&fx, &fx.files).await.status, StatusCode::OK);
    deploy(&fx).await;
    let other_key = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&[5; 32])
            .verifying_key()
            .to_bytes(),
    );

    for (code, remedy, delivery) in [
        ("wrong_node", "node.name", true),
        ("wrong_node", "node.name", false),
        ("bad_signature", "desired_state.trusted_keys", true),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = scenario_config(&fx, dir.path()).await;
        config.catalog.delivery.enabled = delivery;
        if code == "wrong_node" {
            config.node.name = "farm-one".into();
        } else {
            for key in config.desired_state.trusted_keys.values_mut() {
                key.clone_from(&other_key);
            }
        }
        let node = scenario_node(&config).await;
        assert!(!serves(&node).await);

        let rows = farm_rows(&fx).await;
        let row = &rows[0];
        assert_eq!(row["status"], "lagging", "{code}: {row}");
        let report = &row["content"]["report"];
        assert_eq!(report["desired_state_problems"], json!([code]), "{row}");
        assert_eq!(report.get("desired_generation"), None, "{row}");
        let reasons = row["reasons"].to_string();
        assert!(reasons.contains(&format!("({code})")), "{reasons}");
        assert!(reasons.contains(remedy), "{reasons}");
        // A list it cannot verify is said too.
        if code == "bad_signature" {
            let said = async {
                while !farm_rows(&fx).await[0]["reasons"]
                    .to_string()
                    .contains("refuses the kill list")
                {
                    let _ = node.poll_now().await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), said)
                .await
                .expect("the refused kill list is shown");
        }
        node.shutdown().await;
    }

    // Deleted, it stays listed, with why it has not stopped.
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = scenario_config(&fx, dir.path()).await;
    config.node.name = "farm-one".into();
    let node = scenario_node(&config).await;
    let rows = farm_rows(&fx).await;
    let row = rows.iter().find(|n| n["leaving"] == true).expect("leaving");
    let reasons = row["reasons"].to_string();
    assert!(reasons.contains("(wrong_node)"), "{reasons}");
    assert!(!farm_1_revoked(&fx).await);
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
    // The node keeps the catalogue it had, and fleet health says why.
    assert_eq!(catalogue(&fx).await.generation, before.generation);
    let row = farm_health(&fx).await;
    assert_eq!(row["status"], "lagging", "{row}");
    assert!(
        row["reasons"]
            .to_string()
            .contains("its catalogue could not be built"),
        "{row}"
    );
}

/// The record of what waits to be published.
async fn pending(fx: &Fx) -> Option<PendingPublication> {
    fx.h.app
        .port::<dyn Repository<PendingPublication>>()
        .expect("pending publications")
        .get(DESIRED_KEY)
        .await
        .expect("read")
        .map(|v| v.value)
}

/// Waits until a publication past `generation` is stored; false if none comes.
async fn published_past(fx: &Fx, generation: u64) -> bool {
    for _ in 0..400 {
        if desired_generation(fx).await > generation && pending(fx).await.is_some_and(|p| p.done) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    false
}

#[tokio::test]
async fn a_publication_that_is_cut_off_is_flagged_and_still_made() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    let decoy = deploy(&fx).await;
    let before = desired_generation(&fx).await;
    let path = format!("/api/v1/decoys/{decoy}");
    let tag = fx.h.get(&path, &fx.dee).await.etag();

    // The signer takes too long and whoever asked goes away.
    fx.signing_held.store(true, Ordering::SeqCst);
    let lifecycle = format!("{path}/lifecycle");
    let precondition = [("if-match", tag.as_str())];
    let pause = fx.h.call_with(
        Method::POST,
        &lifecycle,
        Some(&fx.dee),
        Some(json!({"state": "paused"})),
        &precondition,
    );
    let cut = tokio::time::timeout(Duration::from_millis(300), pause).await;
    assert!(cut.is_err(), "the request was not cut off");
    // Flagged before the first signature: a server that stops here would still publish it.
    let waiting = pending(&fx).await.expect("flagged");
    assert!(!waiting.done, "{waiting:?}");
    assert_eq!(desired_generation(&fx).await, before);

    // The publication goes on without the request.
    fx.signing_held.store(false, Ordering::SeqCst);
    assert!(published_past(&fx, before).await, "never published");
    let given = state_of(&fx, &fx.node).await;
    assert_eq!(given["decoys"][0]["lifecycle"], "paused", "{given}");
}

/// A kill switch signs its list before anything else: cut off there, the desired state is
/// published at a node's next pull.
#[tokio::test]
async fn a_kill_switch_cut_off_before_the_desired_state_is_published_later() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    deploy(&fx).await;
    let before = desired_generation(&fx).await;
    let ann = fx.h.token("ann", &["analyst"]);

    fx.signing_held.store(true, Ordering::SeqCst);
    let body = json!({"scope": "global", "reason": "INC-3"});
    let engage = fx.h.post("/api/v1/kill-switches", &ann, body);
    let cut = tokio::time::timeout(Duration::from_millis(300), engage).await;
    assert!(cut.is_err(), "the request was not cut off");
    fx.signing_held.store(false, Ordering::SeqCst);
    assert!(pending(&fx).await.is_some_and(|p| !p.done));

    fx.h.env.advance(Duration::from_secs(31));
    node_pulls_desired(&fx).await;
    assert!(desired_generation(&fx).await > before);
    let given = state_of(&fx, &fx.node).await;
    assert_eq!(given["farm_nodes"][0]["state"], "down", "{given}");
}

/// A catalogue that cannot be built is tried again less and less often, without a new
/// generation or a record each time, and is built alone once it can be.
#[tokio::test]
async fn a_catalogue_that_keeps_failing_is_retried_alone_and_more_and_more_rarely() {
    let records = Arc::new(MemoryRepository::<GeneratedWorld>::new(16));
    let port = records.clone();
    let fx = setup_on(true, move |b| {
        b.with_port::<dyn Repository<GeneratedWorld>>(port)
    })
    .await;
    let (decoy, _, _) = deploy_with_world(&fx).await;
    let had = catalogue(&fx).await;
    let persona = had.personas[0].sha256;
    let published = || {
        fx.h.audit
            .records()
            .iter()
            .filter(|r| {
                r.action == "fleet.desired_state.publish" || r.action == "fleet.catalogue.publish"
            })
            .count()
    };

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
    let generation = desired_generation(&fx).await;
    let records_then = published();
    // Flagged, and what the kept catalogue names is still served.
    let waiting = pending(&fx).await.expect("flagged");
    assert!(!waiting.done && waiting.catalogues_only, "{waiting:?}");
    assert_eq!(catalogue(&fx).await.generation, had.generation);
    let r = object(&fx, &fx.node, &persona).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    // Pulls every half minute: the attempts space out, and leave nothing behind.
    for _ in 0..16 {
        fx.h.env.advance(Duration::from_secs(31));
        node_pulls_desired(&fx).await;
    }
    let attempts = pending(&fx).await.expect("flagged").attempts;
    assert!(
        (2..=5).contains(&attempts),
        "{attempts} attempts in 8 minutes"
    );
    assert_eq!(desired_generation(&fx).await, generation);
    assert_eq!(published(), records_then);

    records.set_unavailable(false);
    // Longer than the fifth wait, well within the life of the test's tokens.
    fx.h.env.advance(Duration::from_secs(1000));
    node_pulls_desired(&fx).await;
    let built = catalogue(&fx).await;
    assert_eq!(built.generation, generation);
    assert_eq!(desired_generation(&fx).await, generation);
    assert_eq!(published(), records_then + 1);
    assert!(pending(&fx).await.is_some_and(|p| p.done));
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
async fn health_says_when_a_node_is_behind_or_does_not_report_what_it_was_given() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    let decoy = deploy(&fx).await;
    let published = desired_generation(&fx).await;
    let send = |report: Value| {
        let fx = &fx;
        async move {
            let r = fx.h.post("/api/v1/nodes/report", &fx.node, report).await;
            assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
            farm_health(fx).await
        }
    };
    let reasons = |row: &Value| row["reasons"].to_string();
    let report = |desired: u64, catalogue: u64| {
        json!({"desired_generation": desired, "catalogue_generation": catalogue,
               "releases": [], "problems": [], "failed": []})
    };

    // Right after a publication a node has not had the time.
    let row = send(report(0, 0)).await;
    assert_eq!(row["status"], "unknown", "{row}");
    fx.h.env.advance(Duration::from_secs(121));
    // Without any telemetry, what it reports says it lags.
    let row = farm_health(&fx).await;
    assert_eq!(row["status"], "lagging", "{row}");
    let said = reasons(&row);
    assert!(
        said.contains(&format!("desired generation 0 of {published}")),
        "{said}"
    );
    assert!(
        said.contains(&format!("catalogue generation 0 of {published}")),
        "{said}"
    );

    // Up to date, and silent about the decoy it was given.
    let row = send(report(published, published)).await;
    assert_eq!(row["status"], "lagging", "{row}");
    assert!(
        reasons(&row).contains(&format!("does not report running decoy {decoy}")),
        "{row}"
    );
    // A node that serves only what is labelled for it owes nothing for an unlabelled one.
    let mut labelled = report(published, published);
    labelled["labelled_only"] = json!(true);
    let row = send(labelled).await;
    assert_eq!(row["status"], "unknown", "{row}");
    // Named as running, or as failed: nothing is missing.
    let mut running = report(published, published);
    running["releases"] = json!([{"profile": PROFILE, "bundle_sha256": manifest_sha(&fx.files),
                                  "source": "delivered", "decoys": [decoy]}]);
    let row = send(running).await;
    assert_eq!(row["status"], "unknown", "{row}");
    let mut failed = report(published, published);
    failed["failed"] = json!([{"decoy": decoy, "code": "build_failed"}]);
    let row = send(failed).await;
    assert!(!reasons(&row).contains("does not report"), "{row}");
}

#[tokio::test]
async fn health_names_a_withdrawn_release_and_a_decoy_pinned_to_no_node() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    let decoy = deploy_with(&fx, json!({"rsh.farm-node": "farm-9"})).await;
    let r = fx.h.get("/api/v1/fleet/health", &fx.dee).await;
    let row = &r.json["decoys"][0];
    assert_eq!(row["id"], decoy, "{row}");
    assert!(
        row["reasons"].to_string().contains("served nowhere"),
        "{row}"
    );

    let version = format!("/api/v1/profile-versions/{PROFILE}");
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
    let report = json!({"releases": [{"profile": PROFILE,
                                      "bundle_sha256": manifest_sha(&fx.files),
                                      "source": "delivered", "decoys": [decoy]}],
                        "problems": [], "failed": []});
    let r = fx.h.post("/api/v1/nodes/report", &fx.node, report).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let row = farm_health(&fx).await;
    assert_eq!(row["status"], "lagging", "{row}");
    assert!(
        row["reasons"].to_string().contains("which was withdrawn"),
        "{row}"
    );
}

/// A node fetching a lot of content still hears its switches, and the other way round; only
/// the two operations say they differ.
#[tokio::test]
async fn the_kill_list_has_a_rate_limit_of_its_own() {
    let config = ApiConfig {
        principal_burst: 4,
        principal_rate: 0.001,
        ..relaxed()
    };
    let h = Harness::build(config, |b| b).await;
    let dee = h.token("dee", &["deception"]);
    created(
        &h,
        "/api/v1/farm-nodes",
        &dee,
        json!({"name": "farm-1", "max_sessions": 8, "state": "active"}),
    )
    .await;
    let r = created(&h, "/api/v1/farm-nodes/farm-1/credentials", &dee, json!({})).await;
    let token = r.json["token"].as_str().expect("token").to_owned();
    let pull = |path: &'static str| {
        let (h, token) = (&h, &token);
        async move { h.get(path, token).await.status }
    };
    let mut last = StatusCode::OK;
    for _ in 0..6 {
        last = pull("/api/v1/nodes/catalogue").await;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(pull("/api/v1/nodes/kill-switches").await, StatusCode::OK);
    for _ in 0..6 {
        last = pull("/api/v1/nodes/kill-switches").await;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);

    let ops = h.app.state().operations();
    let own: Vec<&str> = ops
        .iter()
        .filter(|o| o.own_rate_limit)
        .map(|o| o.id)
        .collect();
    assert_eq!(own, ["pullKillSwitches"]);
    // Who may answer a success without an audit record: a node repeating itself, no one else.
    let quiet: Vec<&str> = ops
        .iter()
        .filter(|o| o.may_record_nothing)
        .map(|o| o.id)
        .collect();
    assert_eq!(quiet, ["reportNodeContent"]);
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

    // A node that changes its story all the time makes one record a minute, which counts the
    // changes between.
    for generation in 3..=6 {
        post(generation).await;
    }
    assert_eq!(audited(), 2);
    fx.h.env.advance(Duration::from_secs(61));
    let decoy = "dcy_01h455vb4pex5vsknk084sn02q";
    let failing = json!({"desired_generation": 7, "releases": [], "problems": [],
                         "failed": [{"decoy": decoy, "code": "build_failed"}]});
    let r = fx.h.post("/api/v1/nodes/report", &fx.node, failing).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    assert_eq!(audited(), 3);
    let last =
        fx.h.audit
            .records()
            .into_iter()
            .rfind(|r| r.action == "nodes.content.report")
            .expect("record");
    let detail = serde_json::to_value(&last.detail).expect("detail");
    assert_eq!(detail["unrecorded_changes"], 4, "{detail}");
    assert_eq!(detail["failed"], 1, "{detail}");
}

// ---------------------------------------------------------------------------------------------
// Removals that lose a write, or are cut off.

/// What a [`Rigged`] repository does wrong. Nothing, until a test says so.
#[derive(Default)]
struct Rig {
    /// The next updates that lose against another writer.
    conflicts: AtomicUsize,
    /// Updates fail while set.
    broken: AtomicBool,
    /// Updates never answer while set.
    stuck: AtomicBool,
    /// Deletions wait while set.
    held: AtomicBool,
    /// Updates are stored and never answered while set.
    silent: AtomicBool,
    /// Deletions are stored and answered only once this is cleared.
    slow: AtomicBool,
}

struct Rigged<V> {
    inner: MemoryRepository<V>,
    rig: Arc<Rig>,
}

fn rigged<V>(rig: &Arc<Rig>) -> Arc<dyn Repository<V>>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    Arc::new(Rigged {
        inner: MemoryRepository::new(1000),
        rig: rig.clone(),
    })
}

impl<V> Repository<V> for Rigged<V>
where
    V: Clone + Serialize + DeserializeOwned + Send + Sync + 'static,
{
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Versioned<V>>, StoreError>> {
        self.inner.get(id)
    }

    fn list<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Keyed<V>>, StoreError>> {
        self.inner.list(query)
    }

    fn insert<'a>(
        &'a self,
        id: &'a str,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
        self.inner.insert(id, value)
    }

    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        value: V,
    ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
        Box::pin(async move {
            if self.rig.stuck.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.rig.broken.load(Ordering::SeqCst) {
                return Err(StoreError::Unavailable("disk full".into()));
            }
            if self
                .rig
                .conflicts
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(StoreError::Conflict { current: expected });
            }
            let stored = self.inner.update(id, expected, value).await;
            if self.rig.silent.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            stored
        })
    }

    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            while self.rig.held.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let stored = self.inner.delete(id, expected).await;
            while self.rig.slow.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            stored
        })
    }

    fn scan<'a>(&'a self, limit: usize) -> BoxFuture<'a, Result<Vec<Keyed<V>>, StoreError>> {
        self.inner.scan(limit)
    }
}

/// A fixture whose farm node has a decoy and has pulled its state: its token is in use.
async fn running(replace: impl FnOnce(ApiBuilder) -> ApiBuilder) -> (Fx, Sha256Digest) {
    let fx = setup_on(false, replace).await;
    upload(&fx, &fx.files).await;
    deploy(&fx).await;
    let persona = catalogue(&fx).await.personas[0].sha256;
    let given = state_of(&fx, &fx.node).await;
    assert!(!given["decoys"].as_array().expect("decoys").is_empty());
    (fx, persona)
}

fn told_to_stop(state: &Value) -> bool {
    state["decoys"].as_array().is_none_or(Vec::is_empty)
        && state["farm_nodes"][0]["state"] == "down"
}

/// The first credential of farm node `farm-1`, as the console lists it.
async fn first_farm_credential(fx: &Fx) -> (String, String) {
    let credentials = fx.h.get("/api/v1/node-credentials", &fx.dee).await;
    let own = credentials.json["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter(|c| c["node"]["kind"] == "farm_node")
        .min_by_key(|c| c["id"].as_str().map(str::to_owned))
        .expect("farm credential")
        .clone();
    (
        format!(
            "/api/v1/node-credentials/{}",
            own["id"].as_str().expect("id")
        ),
        own["etag"].as_str().expect("etag").to_owned(),
    )
}

async fn revoke_path(fx: &Fx, path: &str, etag: &str) -> Resp {
    fx.h.call_with(
        Method::DELETE,
        path,
        Some(&fx.dee),
        None,
        &[("if-match", etag)],
    )
    .await
}

/// A token nothing holds would open the next node of the same name: the removal is refused
/// while it cannot be revoked, rather than made and left alive.
#[tokio::test]
async fn a_removal_that_cannot_revoke_an_unused_token_is_refused() {
    let rig = Arc::new(Rig::default());
    let records = rigged::<NodeCredentialRecord>(&rig);
    let (fx, persona) =
        running(move |b| b.with_port::<dyn Repository<NodeCredentialRecord>>(records)).await;
    let unused = farm_node_token(&fx).await;

    rig.broken.store(true, Ordering::SeqCst);
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert!(r.status.is_server_error(), "{} {}", r.status, r.text());
    rig.broken.store(false, Ordering::SeqCst);
    let kept = fx.h.get("/api/v1/farm-nodes/farm-1", &fx.dee).await;
    assert_eq!(kept.status, StatusCode::OK, "{}", kept.text());

    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    assert_eq!(
        node_routes(&fx, &unused, &persona).await,
        vec![StatusCode::UNAUTHORIZED; 5]
    );
}

/// The old node's own polls write its record while the deletion marks it: the mark is tried
/// again, the node is told to stop, and the next node of the name starts clean.
#[tokio::test]
async fn a_deletion_that_loses_a_write_is_still_recorded() {
    let rig = Arc::new(Rig::default());
    let records = rigged::<FarmLeaving>(&rig);
    let (fx, persona) = running(move |b| b.with_port::<dyn Repository<FarmLeaving>>(records)).await;
    says_it_stopped(&fx, &fx.node, desired_generation(&fx).await).await;
    let unused = farm_node_token(&fx).await;

    rig.conflicts.store(2, Ordering::SeqCst);
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    assert_eq!(rig.conflicts.load(Ordering::SeqCst), 0, "no write was lost");

    let told = state_of(&fx, &fx.node).await;
    assert!(told_to_stop(&told), "{told}");
    assert_eq!(
        node_routes(&fx, &unused, &persona).await,
        vec![StatusCode::UNAUTHORIZED; 5]
    );
    created(&fx.h, "/api/v1/farm-nodes", &fx.dee, farm_1(json!({}))).await;
    let rows = farm_rows(&fx).await;
    let fresh = rows
        .iter()
        .find(|r| r.get("leaving").is_none())
        .expect("the new node");
    assert_eq!(fresh.get("content"), None, "{fresh}");
}

/// The answer to a revocation is lost and it is asked again; a leaving node's credential can
/// be revoked too.
#[tokio::test]
async fn a_revocation_can_be_asked_twice() {
    let (fx, persona) = running(|b| b).await;
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    for _ in 0..2 {
        let (path, etag) = first_farm_credential(&fx).await;
        let r = revoke_path(&fx, &path, &etag).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    }
    assert_eq!(
        node_routes(&fx, &fx.node, &persona).await,
        vec![StatusCode::UNAUTHORIZED; 5]
    );
}

/// Another publication ends between the flag and the deletion, and the request is cut off
/// afterwards: the deletion is flagged again, so a node's pull publishes it.
#[tokio::test]
async fn a_removal_is_flagged_again_once_it_is_stored() {
    let nodes = Arc::new(Rig::default());
    let records = Arc::new(Rig::default());
    let farm = rigged::<Stored<FarmNode>>(&nodes);
    let marks = rigged::<FarmLeaving>(&records);
    let (fx, _) = running(move |b| {
        b.with_port::<dyn Repository<Stored<FarmNode>>>(farm)
            .with_port::<dyn Repository<FarmLeaving>>(marks)
    })
    .await;
    let path = "/api/v1/farm-nodes/farm-1";
    let tag = fx.h.get(path, &fx.dee).await.etag();
    nodes.held.store(true, Ordering::SeqCst);
    records.stuck.store(true, Ordering::SeqCst);
    let precondition = [("if-match", tag.as_str())];
    let delete =
        fx.h.call_with(Method::DELETE, path, Some(&fx.dee), None, &precondition);
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let r =
            fx.h.post("/api/v1/desired-state/publish", &fx.dee, json!({}))
                .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        assert!(pending(&fx).await.is_some_and(|p| p.done));
        nodes.held.store(false, Ordering::SeqCst);
    };
    let (cut, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_millis(500), delete),
        meanwhile
    );
    assert!(cut.is_err(), "the request was not cut off");
    let waiting = pending(&fx).await.expect("flagged");
    assert!(!waiting.done, "{waiting:?}");
}

/// A refused retirement leaves a record behind. A node table that is lost afterwards stops
/// nothing: only a removal that was stored does.
#[tokio::test]
async fn a_refused_retirement_never_stops_a_node() {
    let rig = Arc::new(Rig::default());
    let farm = rigged::<Stored<FarmNode>>(&rig);
    let (fx, persona) =
        running(move |b| b.with_port::<dyn Repository<Stored<FarmNode>>>(farm)).await;

    rig.conflicts.store(1, Ordering::SeqCst);
    let retired = json!({"name": "farm-1", "max_sessions": 8, "state": "retired"});
    let r = set_farm_node(&fx, Method::PUT, Some(retired)).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
    assert!(!told_to_stop(&state_of(&fx, &fx.node).await));

    let repo =
        fx.h.app
            .port::<dyn Repository<Stored<FarmNode>>>()
            .expect("farm nodes");
    let record = repo.get("farm-1").await.expect("read").expect("registered");
    repo.delete("farm-1", record.revision)
        .await
        .expect("record lost");
    // Refused, which changes nothing on the node; the kill list still reaches it.
    let mut expected = vec![StatusCode::FORBIDDEN; 5];
    expected[1] = StatusCode::OK;
    assert_eq!(node_routes(&fx, &fx.node, &persona).await, expected);
}

/// Revoking by hand does not stop a machine: its row stays until it has not been heard for as
/// long as it can serve on its last kill list.
#[tokio::test]
async fn a_machine_revoked_by_hand_stays_listed_until_it_is_dark() {
    let (mut fx, _) = running(|b| b).await;
    let (path, etag) = first_farm_credential(&fx).await;
    let r = revoke_path(&fx, &path, &etag).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let rows = farm_rows(&fx).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["leaving"], true, "{rows:?}");
    assert!(
        rows[0]["reasons"]
            .to_string()
            .contains("is revoked or expired"),
        "{rows:?}"
    );
    let switch = engage_global(&fx).await;
    assert!(
        switch["nodes"]
            .as_array()
            .expect("nodes")
            .iter()
            .any(|n| n["node"] == "farm_node:farm-1"),
        "{switch}"
    );
    fx.h.env.advance(Duration::from_secs(24 * 3600 + 1));
    fx.dee = fx.h.token("dee", &["deception"]);
    assert!(farm_rows(&fx).await.is_empty());
}

/// A node that never answers keeps its credential, and its row says until when.
#[tokio::test]
async fn a_leaving_row_says_until_when_the_credential_is_valid() {
    let (fx, _) = running(|b| b).await;
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let credentials = fx.h.get("/api/v1/node-credentials", &fx.dee).await;
    let until = credentials.json["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter(|c| c["node"]["kind"] == "farm_node" && c.get("revoked_at").is_none())
        .find_map(|c| c["expires_at"].as_str())
        .expect("expiry")
        .to_owned();
    let rows = farm_rows(&fx).await;
    let day = &until[..10];
    assert!(
        rows[0]["reasons"].to_string().contains(day),
        "{day} {rows:?}"
    );
}

/// The deletion could never be recorded: the record stops nothing, and the machine is not
/// forgotten.
#[tokio::test]
async fn a_deletion_that_is_never_recorded_is_shown() {
    let rig = Arc::new(Rig::default());
    let records = rigged::<FarmLeaving>(&rig);
    let (fx, _) = running(move |b| b.with_port::<dyn Repository<FarmLeaving>>(records)).await;
    rig.broken.store(true, Ordering::SeqCst);
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    rig.broken.store(false, Ordering::SeqCst);
    let rows = farm_rows(&fx).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(
        rows[0]["reasons"].to_string().contains("was not recorded"),
        "{rows:?}"
    );
    assert_eq!(rows[0]["removal_unrecorded"], true, "{}", rows[0]);
}

// ---------------------------------------------------------------------------------------------
// Changes cut off before they are published.

/// The kill list is signed before the desired state: a sensor change is flagged before
/// either, so a request cut off there is still published at a node's next pull.
#[tokio::test]
async fn a_sensor_change_cut_off_is_published_later() {
    let fx = setup().await;
    upload(&fx, &fx.files).await;
    deploy(&fx).await;
    let before = desired_generation(&fx).await;
    let list = fx.h.get("/api/v1/sensors", &fx.dee).await;
    let id = list.json["items"][0]["id"].as_str().expect("id").to_owned();
    let path = format!("/api/v1/sensors/{id}");
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let down = json!({"id": id, "name": "sensor-eu-1", "group": "eu", "addresses": [ADDRESS],
                      "tunnel_public_key": "dGVzdC1rZXk", "state": "down"});

    fx.signing_held.store(true, Ordering::SeqCst);
    let precondition = [("if-match", tag.as_str())];
    let put =
        fx.h.call_with(Method::PUT, &path, Some(&fx.dee), Some(down), &precondition);
    let cut = tokio::time::timeout(Duration::from_millis(300), put).await;
    assert!(cut.is_err(), "the request was not cut off");
    fx.signing_held.store(false, Ordering::SeqCst);

    fx.h.env.advance(Duration::from_secs(31));
    state_of(&fx, &fx.sensor).await;
    assert!(published_past(&fx, before).await, "never published");
    let given = state_of(&fx, &fx.sensor).await;
    assert_eq!(given["sensors"][0]["state"], "down", "{given}");
}

/// A persona of a deployed decoy is flagged before it is written: the answer to the write is
/// lost, and the change is still published.
#[tokio::test]
async fn a_persona_write_that_never_answers_is_still_flagged() {
    let rig = Arc::new(Rig::default());
    let records = rigged::<Stored<Persona>>(&rig);
    let (fx, _) = running(move |b| b.with_port::<dyn Repository<Stored<Persona>>>(records)).await;
    assert!(pending(&fx).await.is_none_or(|p| p.done));
    let path = format!("/api/v1/personas/{}", fx.persona);
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let mut next = persona_body(PASSWORD);
    next["id"] = json!(fx.persona);
    next["timezone"] = json!("Europe/Paris");

    rig.silent.store(true, Ordering::SeqCst);
    let precondition = [("if-match", tag.as_str())];
    let put =
        fx.h.call_with(Method::PUT, &path, Some(&fx.dee), Some(next), &precondition);
    let cut = tokio::time::timeout(Duration::from_millis(300), put).await;
    assert!(cut.is_err(), "the request was not cut off");
    let waiting = pending(&fx).await.expect("flagged");
    assert!(!waiting.done, "{waiting:?}");
}

/// After a restore, the only node ahead may be one that is leaving: its reports are kept with
/// its removal, and the remedy counts them.
#[tokio::test]
async fn a_leaving_node_that_is_ahead_can_be_recovered_from() {
    let (fx, _) = running(|b| b).await;
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let remedy = json!({"kind": "killswitch.release", "object_id": "generation", "change": {},
                        "reason": "CHG-1"});
    let r =
        fx.h.post("/api/v1/approvals", &fx.dee, remedy.clone())
            .await;
    assert_eq!(r.code(), "policy_violation", "{}", r.text());
    let r =
        fx.h.call_with(
            Method::GET,
            "/api/v1/nodes/kill-switches",
            Some(&fx.node),
            None,
            &[
                ("rsh-kill-generation", "5000"),
                ("rsh-kill-status", "applied"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = fx.h.post("/api/v1/approvals", &fx.dee, remedy).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
}

/// A node is behind from the first publication it misses, however often newer ones follow.
#[tokio::test]
async fn a_node_that_misses_publications_is_behind_however_often_they_come() {
    let (fx, _) = running(|b| b).await;
    let held = desired_generation(&fx).await;
    let says = |generation: u64| {
        let fx = &fx;
        async move {
            let report = json!({"desired_generation": generation, "releases": [], "problems": [],
                                "failed": [], "local_content": true});
            let r = fx.h.post("/api/v1/nodes/report", &fx.node, report).await;
            assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
            let row = farm_health(fx).await;
            row["reasons"]
                .to_string()
                .contains("reports desired generation")
        }
    };
    for publication in 0..3 {
        if publication > 0 {
            fx.h.env.advance(Duration::from_secs(100));
        }
        let r =
            fx.h.post("/api/v1/desired-state/publish", &fx.dee, json!({}))
                .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    }
    // The newest is seconds old; the first one it misses is 200 s old.
    assert!(says(held).await);
    // What was published 100 s ago is not due yet, nor is the newest.
    assert!(!says(held + 1).await);
}

/// The records of action `action`, each with its detail.
fn audit_details(fx: &Fx, action: &str) -> Vec<Value> {
    fx.h.audit
        .records()
        .into_iter()
        .filter(|r| r.action == action)
        .map(|r| serde_json::to_value(&r.detail).expect("detail"))
        .collect()
}

/// A node that is refused over and over writes one record a minute, which counts the others,
/// also when it then stops sending.
#[tokio::test]
async fn refused_reports_are_audited_once_a_minute() {
    let fx = setup().await;
    let send = || async {
        let r =
            fx.h.post("/api/v1/nodes/report", &fx.node, json!({"releases": "no"}))
                .await;
        assert!(r.status.is_client_error(), "{}", r.text());
    };
    for _ in 0..100 {
        send().await;
    }
    assert_eq!(audit_details(&fx, "reportNodeContent").len(), 1);
    fx.h.env.advance(Duration::from_secs(61));
    send().await;
    let records = audit_details(&fx, "reportNodeContent");
    assert_eq!(records.len(), 2);
    assert_eq!(records[1]["unrecorded_refusals"], 99, "{records:?}");

    send().await;
    send().await;
    fx.h.env.advance(Duration::from_secs(61));
    for _ in 0..2 {
        fx.h.get("/api/v1/nodes/kill-switches", &fx.node).await;
    }
    let records = audit_details(&fx, "reportNodeContent");
    assert_eq!(records.len(), 3);
    assert_eq!(records[2]["unrecorded_refusals"], 2, "{records:?}");
}

/// The last change within the minute is recorded once the minute is over, although the node
/// says nothing new: at its next poll, or with its next report.
#[tokio::test]
async fn a_change_held_back_is_recorded_when_the_minute_is_over() {
    let fx = setup().await;
    let says = |generation: u64| says_it_stopped(&fx, &fx.node, generation);
    let generations = || -> Vec<Value> {
        audit_details(&fx, "nodes.content.report")
            .iter()
            .map(|d| d["desired_generation"].clone())
            .collect()
    };
    says(1).await;
    says(2).await;
    fx.h.get("/api/v1/nodes/kill-switches", &fx.node).await;
    assert_eq!(generations(), [json!(1)]);
    fx.h.env.advance(Duration::from_secs(61));
    for _ in 0..2 {
        fx.h.get("/api/v1/nodes/kill-switches", &fx.node).await;
    }
    assert_eq!(generations(), [json!(1), json!(2)]);

    fx.h.env.advance(Duration::from_secs(61));
    says(3).await;
    says(4).await;
    fx.h.env.advance(Duration::from_secs(61));
    says(4).await;
    says(4).await;
    assert_eq!(generations(), [1, 2, 3, 4].map(|g| json!(g)));
}

// ---------------------------------------------------------------------------------------------
// What a removal and a publication must keep doing.

#[tokio::test]
async fn a_change_flagged_during_a_publication_stays_flagged() {
    let (fx, _) = running(|b| b).await;
    let before = desired_generation(&fx).await;
    fx.signing_held.store(true, Ordering::SeqCst);
    let publish =
        fx.h.post("/api/v1/desired-state/publish", &fx.dee, json!({}));
    let cut = tokio::time::timeout(Duration::from_millis(300), publish).await;
    assert!(cut.is_err(), "the request was not cut off");
    // Flagged without a publication of its own, while the first one waits for the signer.
    let labelled = farm_1(json!({"rsh.development-releases": "CHG-1"}));
    let r = set_farm_node(&fx, Method::PUT, Some(labelled)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    fx.signing_held.store(false, Ordering::SeqCst);
    for _ in 0..400 {
        if desired_generation(&fx).await > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(desired_generation(&fx).await > before);
    assert!(pending(&fx).await.is_some_and(|p| !p.done));
}

/// A leaving node, and the generation that told it to stop.
async fn told(fx: &Fx) -> u64 {
    let r = set_farm_node(fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    let given = state_of(fx, &fx.node).await;
    assert!(told_to_stop(&given), "{given}");
    given["generation"].as_u64().expect("generation")
}

async fn still_holds_its_token(fx: &Fx, token: &str) -> bool {
    let status = fx.h.get("/api/v1/nodes/desired-state", token).await.status;
    assert!(
        status == StatusCode::OK || status == StatusCode::UNAUTHORIZED,
        "{status}"
    );
    status == StatusCode::OK
}

#[tokio::test]
async fn a_report_of_an_older_generation_does_not_revoke() {
    let (fx, _) = running(|b| b).await;
    let generation = told(&fx).await;
    assert_eq!(
        says_its_list_is_applied(&fx, &fx.node).await,
        StatusCode::OK
    );
    says_it_stopped(&fx, &fx.node, generation - 1).await;
    assert!(still_holds_its_token(&fx, &fx.node).await);
    says_it_stopped(&fx, &fx.node, generation).await;
    assert!(!still_holds_its_token(&fx, &fx.node).await);
}

/// What the node said before it was removed proves nothing about the removal: neither its
/// report nor its kill list.
#[tokio::test]
async fn what_was_said_before_the_removal_does_not_revoke() {
    for after in ["kill list", "report"] {
        let (fx, _) = running(|b| b).await;
        let ahead = desired_generation(&fx).await + 100;
        says_it_stopped(&fx, &fx.node, ahead).await;
        says_its_list_is_applied(&fx, &fx.node).await;
        fx.h.env.advance(Duration::from_secs(20));
        let generation = told(&fx).await;
        if after == "report" {
            says_it_stopped(&fx, &fx.node, generation).await;
        } else {
            says_its_list_is_applied(&fx, &fx.node).await;
        }
        assert!(still_holds_its_token(&fx, &fx.node).await, "{after}");
    }
}

/// The same name removed twice: the first machine's token stays with the first removal.
#[tokio::test]
async fn a_name_removed_twice_keeps_its_two_machines_apart() {
    let (fx, _) = running(|b| b).await;
    told(&fx).await;
    created(&fx.h, "/api/v1/farm-nodes", &fx.dee, farm_1(json!({}))).await;
    let new = farm_node_token(&fx).await;
    state_of(&fx, &new).await;
    let r = set_farm_node(&fx, Method::DELETE, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());

    let given = state_of(&fx, &new).await;
    let generation = given["generation"].as_u64().expect("generation");
    says_it_stopped(&fx, &new, generation).await;
    says_its_list_is_applied(&fx, &new).await;
    assert!(!still_holds_its_token(&fx, &new).await);
    assert!(still_holds_its_token(&fx, &fx.node).await);
}

#[tokio::test]
async fn an_undone_retirement_leaves_no_record() {
    let (fx, _) = running(|b| b).await;
    let records =
        fx.h.app
            .port::<dyn Repository<FarmLeaving>>()
            .expect("leaving records");
    let retired = json!({"name": "farm-1", "max_sessions": 8, "state": "retired"});
    let r = set_farm_node(&fx, Method::PUT, Some(retired)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(records.scan(10).await.expect("scan").len(), 1);
    let active = json!({"name": "farm-1", "max_sessions": 8, "state": "active"});
    let r = set_farm_node(&fx, Method::PUT, Some(active)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(records.scan(10).await.expect("scan").is_empty());
}

/// Publications go on when their request is cut off: a signer that hangs does not let them
/// pile up without end.
#[tokio::test]
async fn publications_waiting_for_a_signer_are_bounded() {
    let (fx, _) = running(|b| b).await;
    let before = desired_generation(&fx).await;
    fx.signing_held.store(true, Ordering::SeqCst);
    let publish = || {
        fx.h.post("/api/v1/desired-state/publish", &fx.dee, json!({}))
    };
    for _ in 0..16 {
        let cut = tokio::time::timeout(Duration::from_millis(50), publish()).await;
        assert!(cut.is_err(), "the request was not cut off");
    }
    let r = tokio::time::timeout(Duration::from_secs(2), publish())
        .await
        .expect("answered at once");
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert!(pending(&fx).await.is_some_and(|p| !p.done));
    fx.signing_held.store(false, Ordering::SeqCst);
    for _ in 0..400 {
        if desired_generation(&fx).await >= before + 16 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(desired_generation(&fx).await >= before + 16);
}

/// The request is cut off while the store still answers the deletion it committed: the
/// deletion is recorded all the same, and the node is told to stop.
#[tokio::test]
async fn a_deletion_cut_off_while_it_is_stored_is_still_recorded() {
    let rig = Arc::new(Rig::default());
    let farm = rigged::<Stored<FarmNode>>(&rig);
    let (fx, _) = running(move |b| b.with_port::<dyn Repository<Stored<FarmNode>>>(farm)).await;
    let path = "/api/v1/farm-nodes/farm-1";
    let tag = fx.h.get(path, &fx.dee).await.etag();
    rig.slow.store(true, Ordering::SeqCst);
    let precondition = [("if-match", tag.as_str())];
    let delete =
        fx.h.call_with(Method::DELETE, path, Some(&fx.dee), None, &precondition);
    let cut = tokio::time::timeout(Duration::from_millis(300), delete).await;
    assert!(cut.is_err(), "the request was not cut off");
    rig.slow.store(false, Ordering::SeqCst);

    let mut told = false;
    for _ in 0..400 {
        let r = fx.h.get("/api/v1/nodes/desired-state", &fx.node).await;
        told = r.status == StatusCode::OK && told_to_stop(&state_of(&fx, &fx.node).await);
        if told {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(told, "never told to stop");
    assert_eq!(
        audit_details(&fx, "deleteFarmNode").len(),
        1,
        "the deletion is audited"
    );
}

// --- The honeytokens of a generated world ------------------------------------------------------

/// The `rsh-world` test catalogue (fictional products): its worlds have honeytoken slots in
/// documents, shell histories, key files and device configurations.
const SLOTTED_CATALOGUE: &str =
    include_str!("../../../rsh-world/tests/fixtures/illustrative-catalog.yaml");

fn slotted_catalogue() -> rsh_world::Catalog {
    rsh_world::Catalog::from_yaml_str(SLOTTED_CATALOGUE).expect("catalogue")
}

fn slotted_definition() -> Value {
    json!({
        "slug": "northwind", "organisation_name": "Northwind Trading Ltd", "sector": "retail",
        "country": "gb", "seed": 42, "people": 30, "sites": 2,
        "reference_time": "2025-12-01T09:00:00Z"
    })
}

/// The world the engine generates from [`slotted_definition`] (generation is deterministic),
/// before anything fills its slots.
fn unfilled_world() -> rsh_world::World {
    let def: WorldDefinition = serde_json::from_value(slotted_definition()).expect("definition");
    rsh_world::generate(
        def.seed,
        &spec_of(&def).expect("specification"),
        &rsh_world::Packs::builtin().expect("packs"),
        &slotted_catalogue(),
    )
    .expect("world")
}

/// The host with the most slots, and its FQDN.
fn busiest_host(world: &rsh_world::World) -> (String, String) {
    let mut n: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &world.tokens.slots {
        if let Some(h) = &s.context.planted_on {
            *n.entry(h.as_str()).or_default() += 1;
        }
    }
    let id = n.iter().max_by_key(|(_, n)| **n).expect("a slot host").0;
    let host = world.hosts.iter().find(|h| h.id.as_str() == *id);
    (
        (*id).to_owned(),
        host.expect("the host").fqdn.to_ascii_lowercase(),
    )
}

/// Every honeytoken.
async fn honeytokens(fx: &Fx) -> Vec<Value> {
    let mut out = Vec::new();
    let mut path = "/api/v1/honeytokens?limit=500".to_owned();
    loop {
        let r = fx.h.get(&path, &fx.dee).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        out.extend(r.json["items"].as_array().expect("items").clone());
        match r.json["next_cursor"].as_str() {
            Some(c) => path = format!("/api/v1/honeytokens?limit=500&cursor={c}"),
            None => return out,
        }
    }
}

/// Has the persona of the test stand for world host `host` and take its files.
async fn persona_on_host(fx: &Fx, host: &str) {
    let path = format!("/api/v1/personas/{}", fx.persona);
    let tag = fx.h.get(&path, &fx.dee).await.etag();
    let mut next = persona_body(PASSWORD);
    next["id"] = json!(fx.persona);
    next["facts"]["world_host"] = json!(host);
    next["content_roots"] = json!([{"name": "share", "source": "world:northwind/file_trees/*"}]);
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
}

/// The token of each slot of `host` names the decoy, and no other does; returns how many do.
async fn assert_tied(fx: &Fx, frozen: &rsh_world::World, host: &str, decoy: &str) -> usize {
    let tokens = honeytokens(fx).await;
    let mut tied = 0;
    for p in &frozen.tokens.placements {
        let slot = frozen
            .tokens
            .slots
            .iter()
            .find(|s| s.id == p.slot)
            .expect("slot");
        let token = tokens
            .iter()
            .find(|t| t["id"] == p.token_ref.as_str())
            .unwrap_or_else(|| panic!("token {} of {} is not in the store", p.token_ref, p.slot));
        let here = slot
            .context
            .planted_on
            .as_ref()
            .is_some_and(|h| h.as_str() == host);
        if here {
            tied += 1;
            assert_eq!(token["decoys"], json!([decoy]), "{token}");
            let r =
                fx.h.get(&format!("/api/v1/honeytokens/{}", p.token_ref), &fx.dee)
                    .await;
            let placements = r.json["placements"].as_array().expect("placements").clone();
            assert!(
                !placements.is_empty() && placements.iter().all(|x| x["decoy_id"] == decoy),
                "{}",
                r.text()
            );
        } else {
            assert_eq!(token["decoys"], json!([]), "{token}");
        }
    }
    tied
}

/// The frozen world the nodes are given.
async fn delivered_world(fx: &Fx, sha: &str) -> rsh_world::World {
    let published = catalogue(fx).await;
    let [entry] = published.worlds.as_slice() else {
        panic!("{published:?}");
    };
    assert_eq!(entry.sha256.to_hex(), sha);
    let r = object(fx, &fx.node, &entry.sha256).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(Sha256Digest::of(&r.bytes), entry.sha256);
    for needle in ["{{token:", "$synthetic-hash$"] {
        assert!(
            !r.bytes
                .windows(needle.len())
                .any(|w| w == needle.as_bytes()),
            "`{needle}` reaches the nodes"
        );
    }
    serde_json::from_slice(&r.bytes).expect("frozen world")
}

#[tokio::test]
async fn the_honeytokens_of_a_world_are_filled_kept_and_tied_to_its_decoys() {
    let unfilled = unfilled_world();
    let slots = unfilled.tokens.slots.len();
    assert!(slots > 3, "{slots} slots");
    let (host, _) = busiest_host(&unfilled);
    let fx = setup_catalogued("fleet", Some(slotted_catalogue()), |b| b).await;
    let r = created(&fx.h, "/api/v1/worlds", &fx.dee, slotted_definition()).await;
    let world = format!("/api/v1/worlds/{}", r.json["id"].as_str().expect("id"));

    // Generated before any decoy uses it: every slot has its token, tied to none yet.
    let sha = generate(&fx, &world, None).await;
    let tokens = honeytokens(&fx).await;
    assert_eq!(tokens.len(), slots);
    assert!(tokens.iter().all(|t| t["decoys"] == json!([])));
    assert!(
        fx.h.audit
            .records()
            .iter()
            .any(|r| r.action == "world.honeytokens")
    );

    // Deploying a decoy of the world ties the tokens of its host to it.
    persona_on_host(&fx, &host).await;
    let decoy = deploy(&fx).await;
    let frozen = delivered_world(&fx, &sha).await;
    assert_eq!(frozen.tokens.placements.len(), slots);
    let tied = assert_tied(&fx, &frozen, &host, &decoy).await;
    assert!(tied > 0 && tied < slots, "{tied} of {slots}");

    // `getWorld` names the frozen world, which shows every value in clear: downloading it
    // takes the right to read clear passwords, which no role gives. The nodes got it above.
    let r = fx.h.get(&world, &fx.dee).await;
    assert_eq!(r.json["status"]["generated"]["frozen_sha256"], sha.as_str());
    for role in ["analyst", "detection", "intel", "deception", "admin"] {
        let who = fx.h.token("someone", &[role]);
        let r = fx.h.get(&format!("/api/v1/objects/{sha}"), &who).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{role}: {}", r.text());
    }

    // What is planted is the value the store holds.
    for p in &frozen.tokens.placements {
        let r =
            fx.h.post(
                &format!("/api/v1/honeytokens/{}/reveal", p.token_ref),
                &fx.dee,
                json!({"reason": "compare with the world"}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let value = r.json["value"].as_str().expect("value");
        assert!(p.value.ends_with(value), "slot {}", p.slot);
    }

    // Freezing again makes the same world from the same tokens.
    let r =
        fx.h.post(&format!("{world}/content"), &fx.dee, json!({}))
            .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let job = finished_job(&fx, &world, r.json["id"].as_str().expect("job")).await;
    assert_eq!(job["state"], "succeeded", "{job}");
    assert_eq!(job["frozen_sha256"], sha.as_str(), "{job}");
    assert_eq!(honeytokens(&fx).await.len(), slots);
    assert_eq!(assert_tied(&fx, &frozen, &host, &decoy).await, tied);
}

#[tokio::test]
async fn a_world_generated_for_a_deployed_decoy_ties_its_tokens_to_it() {
    let unfilled = unfilled_world();
    let (host, _) = busiest_host(&unfilled);
    let fx = setup_catalogued("fleet", Some(slotted_catalogue()), |b| b).await;
    let r = created(&fx.h, "/api/v1/worlds", &fx.dee, slotted_definition()).await;
    let world = format!("/api/v1/worlds/{}", r.json["id"].as_str().expect("id"));
    persona_on_host(&fx, &host).await;
    let decoy = deploy(&fx).await;
    let sha = generate(&fx, &world, None).await;
    // A generated world reaches the nodes at their next pull.
    node_pulls_desired(&fx).await;
    let frozen = delivered_world(&fx, &sha).await;
    assert!(assert_tied(&fx, &frozen, &host, &decoy).await > 0);
}

/// The job `id` of `world`, once it ended.
async fn finished_job(fx: &Fx, world: &str, id: &str) -> Value {
    for _ in 0..600 {
        let r = fx.h.get(world, &fx.dee).await;
        let jobs = r.json["status"]["jobs"].as_array().expect("jobs").clone();
        if let Some(job) = jobs
            .into_iter()
            .find(|j| j["id"] == id && !j["finished_at"].is_null())
        {
            return job;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("job {id} did not end");
}

/// A minter whose values carry the marker of `rsh-world`'s test minter.
struct SyntheticMinter(DevMinter);

impl TokenMinter for SyntheticMinter {
    fn descriptors(&self) -> Vec<TokenDescriptor> {
        self.0.descriptors()
    }

    fn mint<'a>(&'a self, request: &'a MintRequest) -> BoxFuture<'a, Result<Minted, MintError>> {
        Box::pin(async move {
            let mut minted = self.0.mint(request).await?;
            minted.value = format!("$synthetic-hash${}", minted.value);
            Ok(minted)
        })
    }
}

#[tokio::test]
async fn a_synthetic_password_hash_fails_the_freeze_and_keeps_nothing() {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 6));
    let minter: Arc<dyn TokenMinter> = Arc::new(SyntheticMinter(DevMinter::new(env)));
    let fx = setup_catalogued("fleet", Some(slotted_catalogue()), move |b| {
        b.with_port::<dyn TokenMinter>(minter)
    })
    .await;
    let r = created(&fx.h, "/api/v1/worlds", &fx.dee, slotted_definition()).await;
    let world = format!("/api/v1/worlds/{}", r.json["id"].as_str().expect("id"));
    let r =
        fx.h.post(&format!("{world}/content"), &fx.dee, json!({}))
            .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let job = finished_job(&fx, &world, r.json["id"].as_str().expect("job")).await;
    assert_eq!(job["state"], "failed", "{job}");
    let error = job["error"].as_str().expect("error");
    assert!(error.contains("synthetic password-hash marker"), "{error}");
    let r = fx.h.get(&world, &fx.dee).await;
    assert!(r.json["status"]["generated"].is_null(), "{}", r.text());
    assert_eq!(honeytokens(&fx).await.len(), 0);
}

/// A minter with `space` values per kind, as a descriptor with few placements has: two token
/// identifiers often get the same value.
struct FewValues {
    inner: DevMinter,
    space: u64,
    calls: Arc<AtomicUsize>,
}

impl TokenMinter for FewValues {
    fn descriptors(&self) -> Vec<TokenDescriptor> {
        self.inner.descriptors()
    }

    fn mint<'a>(&'a self, request: &'a MintRequest) -> BoxFuture<'a, Result<Minted, MintError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let mut minted = self.inner.mint(request).await?;
            let digest = Sha256Digest::of(request.token_id.to_string().as_bytes()).to_hex();
            let n = u64::from_str_radix(&digest[..8], 16).expect("hex") % self.space;
            minted.value = match request.kind.as_str() {
                "url" => format!("https://canary.example.test/t/{n}"),
                "dns_name" => format!("t{n}.canary.example.test"),
                kind => format!("few-{kind}-{n}"),
            };
            Ok(minted)
        })
    }
}

/// The catalogued fixture with a minter of `space` values per kind, and the count of its mints.
async fn setup_few_values(space: u64) -> (Fx, Arc<AtomicUsize>) {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 6));
    let calls = Arc::new(AtomicUsize::new(0));
    let minter: Arc<dyn TokenMinter> = Arc::new(FewValues {
        inner: DevMinter::new(env),
        space,
        calls: calls.clone(),
    });
    let fx = setup_catalogued("fleet", Some(slotted_catalogue()), move |b| {
        b.with_port::<dyn TokenMinter>(minter)
    })
    .await;
    (fx, calls)
}

/// Generates the world at `path` and returns the job, ended.
async fn generated_job(fx: &Fx, path: &str) -> Value {
    let r =
        fx.h.post(&format!("{path}/content"), &fx.dee, json!({}))
            .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    finished_job(fx, path, r.json["id"].as_str().expect("job")).await
}

#[tokio::test]
async fn tokens_of_worlds_never_share_a_value() {
    let slots = unfilled_world().tokens.slots.len();
    let space = u64::try_from(slots).expect("slots") * 3;
    let (fx, calls) = setup_few_values(space).await;
    let mut worlds = Vec::new();
    for (slug, seed) in [("northwind", 42), ("southwind", 43)] {
        let mut definition = slotted_definition();
        definition["slug"] = json!(slug);
        definition["seed"] = json!(seed);
        let r = created(&fx.h, "/api/v1/worlds", &fx.dee, definition).await;
        let world = format!("/api/v1/worlds/{}", r.json["id"].as_str().expect("id"));
        let job = generated_job(&fx, &world).await;
        assert_eq!(job["state"], "succeeded", "{job}");
        worlds.push((world, job["frozen_sha256"].clone()));
    }
    let tokens = honeytokens(&fx).await;
    assert!(tokens.len() > slots, "{} tokens", tokens.len());
    // The minter did repeat itself, and every stored value is its own.
    assert!(calls.load(Ordering::SeqCst) > tokens.len());
    let mut values = std::collections::BTreeSet::new();
    for t in &tokens {
        let id = t["id"].as_str().expect("id");
        let r =
            fx.h.post(
                &format!("/api/v1/honeytokens/{id}/reveal"),
                &fx.dee,
                json!({"reason": "compare the values"}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let value = r.json["value"].as_str().expect("value").to_owned();
        assert!(values.insert(value.clone()), "two tokens hold {value}");
    }
    // Freezing again takes the same tokens: the same bytes, no token more.
    for (world, sha) in &worlds {
        let job = generated_job(&fx, world).await;
        assert_eq!(job["state"], "succeeded", "{job}");
        assert_eq!(job["frozen_sha256"], *sha, "{job}");
    }
    assert_eq!(honeytokens(&fx).await.len(), tokens.len());
}

#[tokio::test]
async fn a_descriptor_with_too_few_placements_fails_the_job_and_says_so() {
    let (fx, _) = setup_few_values(1).await;
    let r = created(&fx.h, "/api/v1/worlds", &fx.dee, slotted_definition()).await;
    let world = format!("/api/v1/worlds/{}", r.json["id"].as_str().expect("id"));
    let job = generated_job(&fx, &world).await;
    assert_eq!(job["state"], "failed", "{job}");
    let error = job["error"].as_str().expect("error");
    assert!(error.contains("has too few placements"), "{error}");
    assert_eq!(honeytokens(&fx).await.len(), 0);
}
