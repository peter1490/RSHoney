//! Test harness: an identity provider on 127.0.0.1:0 serving discovery and a key set, token
//! minting with throw-away keys (RS256 from a fixture, ES256 and EdDSA generated per run), an
//! application on in-memory ports, and request helpers that call the router in process.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt;
use parking_lot::Mutex;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair};
use rsh_api::audit::{AuditLog, AuditRecord, MemoryAuditLog};
use rsh_api::auth::fetch::ReqwestFetcher;
use rsh_api::auth::oidc::{OidcConfig, OidcVerifier};
use rsh_api::backend::StoreBackend;
use rsh_api::modules::sessions::model::SessionRecord;
use rsh_api::{ApiBuilder, ApiConfig, App};
use rsh_base::{Env, TestEnv};
use serde_json::{Value, json};
use tower::ServiceExt;

pub const AUDIENCE: &str = "rsh-api";
/// 2026-01-01T00:00:00Z.
pub const START: u64 = 1_767_225_600;

pub enum Key {
    Rsa(RsaKeyPair, Value),
    Es256(EcdsaKeyPair, Value),
    EdDsa(Ed25519KeyPair, Value),
}

impl Key {
    fn alg(&self) -> &'static str {
        match self {
            Key::Rsa(..) => "RS256",
            Key::Es256(..) => "ES256",
            Key::EdDsa(..) => "EdDSA",
        }
    }
    fn jwk(&self) -> &Value {
        match self {
            Key::Rsa(_, j) | Key::Es256(_, j) | Key::EdDsa(_, j) => j,
        }
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match self {
            Key::Rsa(k, _) => {
                let mut sig = vec![0; k.public().modulus_len()];
                k.sign(&signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig)
                    .unwrap();
                sig
            }
            Key::Es256(k, _) => k.sign(&rng, msg).unwrap().as_ref().to_vec(),
            Key::EdDsa(k, _) => k.sign(msg).as_ref().to_vec(),
        }
    }
}

pub fn rsa_key(index: usize, kid: &str) -> Key {
    let fixture: Value =
        serde_json::from_str(include_str!("../../fixtures/test-rsa-keys.json")).unwrap();
    let k = &fixture["keys"][index];
    let der = STANDARD
        .decode(k["pkcs8_der_b64"].as_str().unwrap())
        .unwrap();
    let pair = RsaKeyPair::from_pkcs8(&der).unwrap();
    let jwk =
        json!({"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": k["n"], "e": k["e"]});
    Key::Rsa(pair, jwk)
}

pub fn es256_key(kid: &str) -> Key {
    let rng = SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
    let point = pair.public_key().as_ref().to_vec();
    let jwk = json!({"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig",
        "x": URL_SAFE_NO_PAD.encode(&point[1..33]), "y": URL_SAFE_NO_PAD.encode(&point[33..65])});
    Key::Es256(pair, jwk)
}

pub fn eddsa_key(kid: &str) -> Key {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let jwk = json!({"kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig",
        "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref())});
    Key::EdDsa(pair, jwk)
}

/// A minimal identity provider: discovery document and key set on 127.0.0.1:0.
pub struct Idp {
    pub issuer: String,
    pub addr: SocketAddr,
    /// Keys served in the key set.
    pub published: Arc<Mutex<Vec<Value>>>,
    /// Key-set fetches served.
    pub fetches: Arc<Mutex<u32>>,
}

impl Idp {
    pub async fn start(keys: &[&Key]) -> Idp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}/dex");
        let published = Arc::new(Mutex::new(
            keys.iter().map(|k| k.jwk().clone()).collect::<Vec<_>>(),
        ));
        let fetches = Arc::new(Mutex::new(0u32));
        let (p2, f2, i2) = (published.clone(), fetches.clone(), issuer.clone());
        let app = Router::new()
            .route(
                "/dex/.well-known/openid-configuration",
                get(move || {
                    let i = i2.clone();
                    async move { axum::Json(json!({"issuer": i, "jwks_uri": format!("{i}/keys")})) }
                }),
            )
            .route(
                "/dex/keys",
                get(move || {
                    let p = p2.clone();
                    let f = f2.clone();
                    async move {
                        *f.lock() += 1;
                        axum::Json(json!({"keys": p.lock().clone()}))
                    }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Idp {
            issuer,
            addr,
            published,
            fetches,
        }
    }

    pub fn publish(&self, keys: &[&Key]) {
        *self.published.lock() = keys.iter().map(|k| k.jwk().clone()).collect();
    }
}

pub fn now_secs(env: &TestEnv) -> i64 {
    rsh_base::unix_seconds(env) as i64
}

/// Mints a compact JWS with `key` (kid from its JWK) over `claims`.
pub fn mint(key: &Key, claims: &Value) -> String {
    let kid = key.jwk()["kid"].as_str().unwrap();
    let header = json!({"alg": key.alg(), "kid": kid, "typ": "JWT"});
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
    );
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

/// Whether the suites using this copy of the harness run on the `rsh-store` adapters: the
/// copy instantiated under `store::` (see `main.rs`), or any copy with
/// `RSH_API_TEST_BACKEND=store`.
pub fn store_backend() -> bool {
    module_path!().contains("::store::")
        || std::env::var("RSH_API_TEST_BACKEND").is_ok_and(|v| v == "store")
}

/// The audit log of a test application, on either backend.
#[derive(Clone)]
pub enum AuditProbe {
    /// The framework's in-memory log.
    Memory(Arc<MemoryAuditLog>),
    /// The state store's chain (in-memory double of `rsh-store`).
    Store(Arc<StoreBackend>),
}

impl AuditProbe {
    /// Every record, oldest first.
    pub fn records(&self) -> Vec<AuditRecord> {
        match self {
            AuditProbe::Memory(m) => m.records(),
            AuditProbe::Store(b) => {
                let mut r = futures::FutureExt::now_or_never(b.audit_log().records())
                    .expect("the in-memory state store answers at once")
                    .expect("audit records");
                r.sort_by_key(|x| x.seq);
                r
            }
        }
    }

    /// Makes every audit write fail.
    pub fn set_failing(&self, v: bool) {
        match self {
            AuditProbe::Memory(m) => m.set_failing(v),
            AuditProbe::Store(b) => b.audit_log().set_failing(v),
        }
    }

    /// `Ok` when the chain is intact, else the first broken sequence number.
    pub fn verify_chain(&self) -> Result<(), u64> {
        match self {
            AuditProbe::Memory(m) => m.verify_chain(),
            AuditProbe::Store(b) => {
                let v = futures::FutureExt::now_or_never(b.audit_log().verify())
                    .expect("the in-memory state store answers at once")
                    .expect("verification");
                match v.broken {
                    None => Ok(()),
                    Some((seq, _)) => Err(u64::try_from(seq).unwrap_or(0)),
                }
            }
        }
    }

    /// Alters a record in place (in-memory log only); false when the backend cannot.
    pub fn tamper(&self, seq: u64, f: impl FnOnce(&mut AuditRecord)) -> bool {
        match self {
            AuditProbe::Memory(m) => {
                m.tamper(seq, f);
                true
            }
            AuditProbe::Store(_) => false,
        }
    }
}

pub struct Harness {
    pub audit: AuditProbe,
    pub app: App,
    pub env: Arc<TestEnv>,
    pub idp: Idp,
    pub key: Key,
    /// Verify the store's audit chain when dropped (in-memory store backend).
    pub verify_on_drop: bool,
}

impl Harness {
    /// The `rsh-store` backend, when this binary runs on it.
    pub fn backend(&self) -> Option<Arc<StoreBackend>> {
        match &self.audit {
            AuditProbe::Store(b) => Some(b.clone()),
            AuditProbe::Memory(_) => None,
        }
    }
}

/// Writes the events of `rec` to `events` (each event carries its session and transaction
/// identifiers, as the ingest writes them).
pub async fn insert_events(events: &dyn rsh_store::events::EventStore, rec: &SessionRecord) {
    let rows = rec
        .transactions
        .iter()
        .map(|t| {
            let mut e = t.event.clone();
            e.rshoney.session.get_or_insert_with(Default::default).id =
                Some(rec.summary.id.to_string());
            e.rshoney
                .transaction
                .get_or_insert_with(Default::default)
                .id = Some(t.id.to_string());
            rsh_store::events::PreparedEvent::prepare(&e, 1 << 20).expect("storable event")
        })
        .collect();
    let batch = rsh_store::events::EventBatch::new(rows);
    events.insert(&batch).await.expect("events stored");
}

/// [`insert_events`] on the in-memory events store of `backend`.
pub fn seed_events(backend: &StoreBackend, rec: &SessionRecord) {
    futures::FutureExt::now_or_never(insert_events(backend.events().as_ref(), rec))
        .expect("the in-memory events store answers at once");
}

impl Drop for Harness {
    /// On the store backend, every test ends with the audit chain verified by the store.
    fn drop(&mut self) {
        if self.verify_on_drop && !std::thread::panicking() {
            assert_eq!(self.audit.verify_chain(), Ok(()), "audit chain broken");
        }
    }
}

/// Registers `sha` as a file the platform built, as its packagers and its renderer do.
pub async fn built(h: &Harness, sha: rsh_core::Sha256Digest) {
    use rsh_api::backend::objects::BuiltObject;
    use rsh_api::modules::sessions::marks::register_built;
    let repo = h
        .app
        .port::<dyn rsh_api::store::Repository<BuiltObject>>()
        .unwrap();
    let record = BuiltObject {
        what: "package".to_owned(),
        reference: sha.to_hex(),
        size: 0,
        built_at: rsh_core::Timestamp::from_unix_seconds(START as i64).unwrap(),
        marked: false,
    };
    assert!(register_built(repo.as_ref(), &sha, record).await);
}

pub fn group(role: &str) -> String {
    format!("rsh-{role}")
}

impl Harness {
    pub async fn new() -> Harness {
        Self::with_config(ApiConfig::default()).await
    }

    pub async fn with_config(config: ApiConfig) -> Harness {
        Self::build(config, |b| b).await
    }

    pub async fn build(config: ApiConfig, f: impl FnOnce(ApiBuilder) -> ApiBuilder) -> Harness {
        Self::assemble(config, None, f).await
    }

    /// An application on `backend` (real stores in the Docker tests).
    pub async fn build_on(
        backend: Arc<StoreBackend>,
        config: ApiConfig,
        f: impl FnOnce(ApiBuilder) -> ApiBuilder,
    ) -> Harness {
        Self::assemble(config, Some(backend), f).await
    }

    async fn assemble(
        config: ApiConfig,
        backend: Option<Arc<StoreBackend>>,
        f: impl FnOnce(ApiBuilder) -> ApiBuilder,
    ) -> Harness {
        let key = rsa_key(0, "k1");
        let idp = Idp::start(&[&key]).await;
        let env = Arc::new(TestEnv::new(START, 7));
        let oidc = OidcVerifier::new(
            OidcConfig::new(&idp.issuer, AUDIENCE),
            Arc::new(ReqwestFetcher::new(Duration::from_secs(5)).unwrap()),
            env.clone(),
        );
        let builder = ApiBuilder::new(env.clone(), config).with_oidc(Arc::new(oidc));
        let (audit, builder, verify_on_drop) = match backend {
            Some(b) => {
                let builder = b.install(builder);
                (AuditProbe::Store(b), builder, false)
            }
            None if store_backend() => {
                let b = Arc::new(StoreBackend::memory(env.clone()));
                let builder = b.install(builder);
                (AuditProbe::Store(b), builder, true)
            }
            None => {
                let audit = Arc::new(MemoryAuditLog::default());
                let builder = builder.with_port::<dyn AuditLog>(audit.clone());
                (AuditProbe::Memory(audit), builder, false)
            }
        };
        let app = f(builder).build().unwrap();
        Harness {
            audit,
            app,
            env,
            idp,
            key,
            verify_on_drop,
        }
    }

    pub fn claims(&self, sub: &str, roles: &[&str]) -> Value {
        let now = now_secs(&self.env);
        json!({
            "iss": self.idp.issuer,
            "aud": AUDIENCE,
            "sub": sub,
            "iat": now,
            "nbf": now,
            "exp": now + 3600,
            "email": format!("{sub}@example.test"),
            "name": sub,
            "groups": roles.iter().map(|r| group(r)).collect::<Vec<_>>(),
        })
    }

    /// A token for `sub` holding `roles`.
    pub fn token(&self, sub: &str, roles: &[&str]) -> String {
        mint(&self.key, &self.claims(sub, roles))
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Resp {
        self.call_with(method, path, token, body, &[]).await
    }

    pub async fn call_with(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        headers: &[(&str, &str)],
    ) -> Resp {
        let mut b = Request::builder().method(method).uri(path);
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let req = match body {
            Some(v) => b
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&v).unwrap()))
                .unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        self.send(req).await
    }

    pub async fn send(&self, req: Request<Body>) -> Resp {
        let resp = self.app.router().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Resp {
            status,
            headers,
            json,
            bytes: bytes.to_vec(),
        }
    }

    pub async fn get(&self, path: &str, token: &str) -> Resp {
        self.call(Method::GET, path, Some(token), None).await
    }

    pub async fn post(&self, path: &str, token: &str, body: Value) -> Resp {
        self.call(Method::POST, path, Some(token), Some(body)).await
    }
}

#[derive(Debug)]
pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub json: Value,
    pub bytes: Vec<u8>,
}

impl Resp {
    pub fn code(&self) -> &str {
        self.json["code"].as_str().unwrap_or("")
    }
    pub fn etag(&self) -> String {
        self.headers
            .get("etag")
            .and_then(|v: &HeaderValue| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

pub fn env_now(env: &TestEnv) -> rsh_core::Timestamp {
    rsh_core::Timestamp::now(env as &dyn Env)
}

/// The application's contract, for validating real responses against declared schemas.
pub struct Contract {
    pub doc: Value,
}

/// The `type/subtype` (lower case) and the parameters (name lower case, value unquoted) of a
/// media type such as `text/plain; version=0.0.4; charset=utf-8`.
fn media_parts(media: &str) -> (String, Vec<(String, String)>) {
    let mut parts = media.split(';');
    let essence = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let params = parts
        .filter_map(|p| {
            let (name, value) = p.split_once('=')?;
            Some((
                name.trim().to_ascii_lowercase(),
                value.trim().trim_matches('"').to_owned(),
            ))
        })
        .collect();
    (essence, params)
}

impl Contract {
    pub fn of(app: &App) -> Contract {
        Contract {
            doc: app.state().contract().clone(),
        }
    }

    /// `(path template, method, operation)` of `op_id`.
    pub fn find(&self, op_id: &str) -> Option<(String, String, Value)> {
        let paths = self.doc["paths"].as_object()?;
        for (path, item) in paths {
            for (method, op) in item.as_object()? {
                if op["operationId"] == op_id {
                    return Some((path.clone(), method.clone(), op.clone()));
                }
            }
        }
        None
    }

    /// A validator for `schema`, with the document's components resolvable.
    pub fn validator(&self, schema: &Value) -> jsonschema::Validator {
        let root = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "components": self.doc["components"],
            "allOf": [schema],
        });
        jsonschema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .build(&root)
            .unwrap_or_else(|e| panic!("schema does not compile: {e}\n{schema}"))
    }

    /// Checks that `resp` is a declared response of `op_id` and matches its schema; problem
    /// responses must carry a code the operation declares.
    pub fn check(&self, op_id: &str, resp: &Resp) {
        let (_, _, op) = self
            .find(op_id)
            .unwrap_or_else(|| panic!("no operation {op_id}"));
        let status = resp.status.as_u16().to_string();
        let declared = &op["responses"][&status];
        assert!(
            declared.is_object(),
            "{op_id}: status {status} is not declared ({})",
            resp.text()
        );
        let full_ctype = resp
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let (ctype, ctype_params) = media_parts(full_ctype);
        if resp.status.as_u16() >= 400 {
            assert_eq!(
                ctype,
                "application/problem+json",
                "{op_id}: {}",
                resp.text()
            );
            let codes = op["x-rsh-error-codes"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            assert!(
                codes.iter().any(|c| c == resp.code()),
                "{op_id}: error code `{}` not declared ({codes:?})",
                resp.code()
            );
        }
        let Some(content) = declared["content"].as_object() else {
            assert!(resp.bytes.is_empty(), "{op_id}: {status} declares no body");
            return;
        };
        // A declared media type matches on its type and subtype, and every parameter it names
        // (`version=0.0.4`, TAXII's `version=2.1`) must be in the answer with the same value;
        // parameters the answer adds (`charset`) are not part of the declaration.
        let Some(media) = content.iter().find_map(|(key, media)| {
            let (essence, params) = media_parts(key);
            (essence == ctype && params.iter().all(|p| ctype_params.contains(p))).then_some(media)
        }) else {
            panic!(
                "{op_id}: {status} does not declare {full_ctype} ({:?})",
                content.keys()
            );
        };
        let Some(schema) = media.get("schema") else {
            return;
        };
        let v = self.validator(schema);
        let docs: Vec<Value> = if ctype == "application/x-ndjson" {
            // JSON lines: the schema describes one line.
            resp.text()
                .lines()
                .map(|l| {
                    serde_json::from_str(l)
                        .unwrap_or_else(|e| panic!("{op_id}: bad JSON line {e}: {l}"))
                })
                .collect()
        } else if ctype.ends_with("json") {
            vec![resp.json.clone()]
        } else {
            Vec::new()
        };
        for doc in &docs {
            let errors: Vec<String> = v
                .iter_errors(doc)
                .map(|e| format!("{} at {}", e, e.instance_path()))
                .collect();
            assert!(
                errors.is_empty(),
                "{op_id} {status}: response does not match its schema: {errors:#?}\n{doc}"
            );
        }
    }
}

impl Harness {
    /// The contract of this application.
    pub fn contract(&self) -> Contract {
        Contract::of(&self.app)
    }
}

/// Defaults with rate limits out of the way (table-driven tests send many requests at one
/// instant of the test clock).
pub fn relaxed() -> ApiConfig {
    ApiConfig {
        principal_burst: 1_000_000,
        anonymous_burst: 1_000_000,
        ..ApiConfig::default()
    }
}

/// Registers a profile version (always in `development`, the only channel registration takes)
/// and, for `canary`, `fleet` or `withdrawn`, moves it there in the repository: the state a
/// promotion through the fidelity gate would have left, without the gate.
#[allow(dead_code)]
pub async fn seed_profile_version(
    h: &Harness,
    token: &str,
    profile: &str,
    bundle_sha256: &str,
    channel: &str,
) {
    use rsh_api::modules::fleet::model::{ProfileVersion, ReleaseChannel};
    use rsh_api::modules::shared::Stored;
    use rsh_api::store::Repository;
    let r = h
        .post(
            "/api/v1/profile-versions",
            token,
            json!({"profile": profile, "bundle_sha256": bundle_sha256, "channel": "development"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let to: ReleaseChannel = serde_json::from_value(json!(channel)).expect("channel");
    if to == ReleaseChannel::Development {
        return;
    }
    let repo = h
        .app
        .port::<dyn Repository<Stored<ProfileVersion>>>()
        .expect("profile version repository");
    let cur = repo.get(profile).await.expect("read").expect("registered");
    let mut next = cur.value.clone();
    next.spec.channel = to;
    repo.update(profile, cur.revision, next)
        .await
        .expect("seed channel");
}
