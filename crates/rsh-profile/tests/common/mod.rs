//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env, TestEnv,
};
use rsh_profile::{
    Bundle, DecoyConfig, HandlerCall, HandlerError, HandlerHost, HandlerResponse,
    HoneytokenRequest, HoneytokenSource, HttpRequestView, LoadOptions, MemoryStateStore, Outcome,
    RequestContext, ResponsePlan, Runtime, RuntimeDeps, read_dir_files,
};

/// Start of every test clock: 2026-03-01T12:00:00Z.
pub const T0: u64 = 1_772_366_400;

pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/illustrative-gateway")
}

pub fn fixture_files() -> BTreeMap<String, Bytes> {
    read_dir_files(&fixture_dir(), &LoadOptions::default()).expect("fixture readable")
}

pub fn load_fixture() -> Arc<Bundle> {
    match Bundle::load_dir(&fixture_dir(), &LoadOptions::default()) {
        Ok(b) => Arc::new(b),
        Err(e) => panic!("fixture does not load:\n{e}"),
    }
}

/// The persona of the illustrative decoy.
pub fn facts() -> serde_json::Value {
    serde_json::json!({
        "host": { "name": "gw-edge-01", "boot_time": "2026-02-27T08:00:00Z" },
        "files": { "index_mtime": 1767225600 },
        "product": { "version_label": "4.2.1 (build 1187)", "ssh_version": "4.2" }
    })
}

/// Accepts the password `correct-horse` for any user, as principal `honey-<user>`.
pub struct TestAuth;

impl AuthPolicy for TestAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        Box::pin(async move {
            match &credential.secret {
                CapturedSecret::Plaintext { password } if password == "correct-horse" => {
                    AuthDecision::Accept {
                        principal: format!(
                            "honey-{}",
                            credential.username.clone().unwrap_or_default()
                        ),
                    }
                }
                _ => AuthDecision::Reject,
            }
        })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        Some("correct-horse".to_owned())
    }
}

/// Deterministic honeytoken values: `<token>-for-<decoy>`.
pub struct TestTokens;

impl HoneytokenSource for TestTokens {
    fn resolve(&self, r: &HoneytokenRequest<'_>) -> Option<String> {
        Some(format!("{}-for-{}", r.token, r.decoy))
    }
}

/// Echoes the handler configuration and route in a fixed response.
pub struct TestHandlers;

impl HandlerHost for TestHandlers {
    fn call<'a>(
        &'a self,
        call: HandlerCall<'a>,
    ) -> BoxFuture<'a, Result<HandlerResponse, HandlerError>> {
        Box::pin(async move {
            if call.config.get("mode").and_then(|m| m.as_str()) == Some("fail") {
                return Err(HandlerError("asked to fail".into()));
            }
            let body = Bytes::from(format!(
                "handler={} route={} module={} bytes={} mode={}",
                call.handler,
                call.route,
                &call.module_sha256[..8],
                call.module.len(),
                call.config["mode"]
            ));
            Ok(HandlerResponse {
                status_line: Some(Bytes::from_static(b"HTTP/1.1 200 OK")),
                headers: vec![rsh_profile::PlannedHeader::Pair {
                    name: Bytes::from_static(b"Content-Length"),
                    separator: Bytes::from_static(b": "),
                    value: Bytes::from(body.len().to_string()),
                }],
                line_ending: rsh_profile::LineEnding::Crlf,
                body,
                framing: rsh_profile::Framing::ContentLength,
                connection: rsh_profile::ConnectionDisposition::KeepAlive,
            })
        })
    }
}

pub struct Harness {
    pub env: Arc<TestEnv>,
    pub store: Arc<MemoryStateStore>,
    pub runtime: Runtime,
    pub conn: ConnInfo,
}

impl Harness {
    pub fn new(packs: &[&str]) -> Self {
        Self::with_seed(packs, 7)
    }

    pub fn with_seed(packs: &[&str], seed: u64) -> Self {
        Self::build(load_fixture(), packs, seed)
    }

    pub fn build(bundle: Arc<Bundle>, packs: &[&str], seed: u64) -> Self {
        let env = Arc::new(TestEnv::new(T0, seed));
        let dyn_env: Arc<dyn Env> = env.clone();
        let store = Arc::new(MemoryStateStore::new(dyn_env.clone(), 10_000));
        let deps = RuntimeDeps::new(dyn_env, store.clone())
            .with_auth(Arc::new(TestAuth))
            .with_honeytokens(Arc::new(TestTokens))
            .with_handlers(Arc::new(TestHandlers));
        let config = DecoyConfig {
            decoy_id: "dcy-illustrative".to_owned(),
            facts: facts(),
            enabled_packs: packs.iter().map(|s| (*s).to_owned()).collect(),
            state_ttls: Default::default(),
        };
        let runtime = match Runtime::new(bundle, config, deps) {
            Ok(r) => r,
            Err(e) => panic!("runtime: {e}"),
        };
        Self {
            env,
            store,
            runtime,
            conn: ConnInfo::for_test(),
        }
    }

    pub async fn send(&self, req: &HttpRequestView) -> Outcome {
        self.runtime
            .respond(
                req,
                &RequestContext {
                    conn: &self.conn,
                    actor: Some("actor-1"),
                },
            )
            .await
    }

    pub async fn send_as(&self, req: &HttpRequestView, conn: &ConnInfo, actor: &str) -> Outcome {
        self.runtime
            .respond(
                req,
                &RequestContext {
                    conn,
                    actor: Some(actor),
                },
            )
            .await
    }

    pub async fn answer(&self, req: &HttpRequestView) -> ResponsePlan {
        match self.send(req).await {
            Outcome::Answer(p) => p,
            Outcome::Miss(m) => panic!("expected an answer, got a miss: {m:#?}"),
        }
    }
}

pub fn get(target: &str) -> HttpRequestView {
    HttpRequestView::new("GET", Bytes::copy_from_slice(target.as_bytes()))
        .with_header("Host", "gw.example.test")
}

pub fn form_post(target: &str, body: &str) -> HttpRequestView {
    HttpRequestView::new("POST", Bytes::copy_from_slice(target.as_bytes()))
        .with_header("Host", "gw.example.test")
        .with_header("Content-Type", "application/x-www-form-urlencoded")
        .with_body(Bytes::copy_from_slice(body.as_bytes()))
}

pub fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// The fixture's files with edits applied: `(path, Some(new content))` replaces or adds a
/// file, `(path, None)` removes it. The manifest is dropped, so load with
/// [`no_manifest`].
pub fn edited_files(edits: &[(&str, Option<&str>)]) -> BTreeMap<String, Bytes> {
    let mut files = fixture_files();
    files.remove("manifest.yaml");
    for (path, content) in edits {
        match content {
            Some(c) => {
                files.insert((*path).to_owned(), Bytes::copy_from_slice(c.as_bytes()));
            }
            None => {
                files.remove(*path);
            }
        }
    }
    files
}

/// Replaces `from` with `to` in one fixture file (which must contain it).
pub fn replace_in(path: &str, from: &str, to: &str) -> String {
    let files = fixture_files();
    let src = text(files.get(path).expect("fixture file"));
    assert!(src.contains(from), "{path} does not contain {from:?}");
    src.replacen(from, to, 1)
}

pub fn no_manifest() -> LoadOptions {
    LoadOptions {
        require_manifest: false,
        ..LoadOptions::default()
    }
}

/// Loads edited fixture files, panicking with the diagnostics on failure.
pub fn load_edited(edits: &[(&str, Option<&str>)]) -> Arc<Bundle> {
    match Bundle::from_files(edited_files(edits), &no_manifest()) {
        Ok(b) => Arc::new(b),
        Err(e) => panic!("edited fixture does not load:\n{e}"),
    }
}

/// Loads edited fixture files and returns the error.
pub fn load_error(edits: &[(&str, Option<&str>)]) -> rsh_profile::BundleError {
    match Bundle::from_files(edited_files(edits), &no_manifest()) {
        Ok(_) => panic!("edited fixture unexpectedly loads"),
        Err(e) => e,
    }
}
