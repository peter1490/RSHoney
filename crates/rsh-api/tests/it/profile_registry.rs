//! The profile registry over uploaded releases: what an uploaded, signed bundle says reaches
//! the profile pages and the exploit pages, survives a restart on the stores, and follows the
//! keys the server trusts.
//!
//! The bundle is `rsh-profile`'s `illustrative-gateway` fixture (a fictional product), signed
//! here with a test key.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{Method, StatusCode};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rsh_base::{Env, TestEnv};
use rsh_core::Sha256Digest;
use serde_json::{Value, json};

use rsh_api::backend::StoreBackend;
use rsh_api::modules::exploits::model::ExploitRecord;
use rsh_api::modules::exploits::stats::{ExploitStats, MemoryExploitStats};
use rsh_api::modules::profiles::ports::ProfileRegistry;
use rsh_api::modules::profiles::registry::BundleTrust;

use super::common::{self, Harness, relaxed};

const PROFILE: &str = "illustrative-gateway@4.2.1";
const NAME: &str = "illustrative-gateway";
pub(crate) const CVE: &str = "CVE-0000-00001";
const KEY_ID: &str = "test-release-key";

fn fixture_files() -> BTreeMap<String, Bytes> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rsh-profile/tests/fixtures/illustrative-gateway");
    rsh_profile::read_dir_files(&root, &rsh_profile::LoadOptions::default()).expect("fixture")
}

pub(crate) fn key_pair(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("key")
}

/// The fixture with a `signature.yaml` by `pair` under [`KEY_ID`].
pub(crate) fn signed_files(pair: &Ed25519KeyPair) -> BTreeMap<String, Bytes> {
    let mut files = fixture_files();
    let signature = STANDARD.encode(pair.sign(&files["manifest.yaml"]).as_ref());
    files.insert(
        "signature.yaml".into(),
        Bytes::from(format!(
            "algorithm: ed25519\nkey_id: {KEY_ID}\nsignature: {signature}\n"
        )),
    );
    files
}

pub(crate) fn trust(pair: &Ed25519KeyPair) -> Arc<BundleTrust> {
    let public = hex::encode(pair.public_key().as_ref());
    Arc::new(BundleTrust::from_hex([(KEY_ID, public.as_str())]).expect("trust"))
}

fn exploits() -> Arc<MemoryExploitStats> {
    let stats = Arc::new(MemoryExploitStats::new(100));
    stats
        .upsert(
            serde_json::from_value::<ExploitRecord>(json!({
                "vuln": CVE, "first_seen": "2025-12-31T20:00:00Z",
                "last_seen": "2025-12-31T23:30:00Z", "sessions": 2, "sources": 1,
                "severity": "high"
            }))
            .expect("record"),
        )
        .expect("upsert");
    stats
}

fn backend() -> Arc<StoreBackend> {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 7));
    Arc::new(StoreBackend::memory(env))
}

/// One server process on `backend`.
async fn server(backend: &Arc<StoreBackend>, trust: Arc<BundleTrust>) -> Harness {
    Harness::build_on(backend.clone(), relaxed(), move |b| {
        b.with_port::<BundleTrust>(trust)
            .with_port::<dyn ExploitStats>(exploits())
    })
    .await
}

pub(crate) async fn upload(h: &Harness, files: &BTreeMap<String, Bytes>) {
    let dee = h.token("dee", &["deception"]);
    let digest = Sha256Digest::of(&files["manifest.yaml"]).to_hex();
    common::seed_profile_version(h, &dee, PROFILE, &digest, "development").await;
    let body: BTreeMap<&String, String> =
        files.iter().map(|(p, b)| (p, STANDARD.encode(b))).collect();
    let r = h
        .call(
            Method::PUT,
            &format!("/api/v1/profile-versions/{PROFILE}/bundle"),
            Some(&dee),
            Some(json!({"files": body})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

/// The registry row of the version in `listProfiles`.
pub(crate) async fn listed(h: &Harness) -> Value {
    let vic = h.token("vic", &["viewer"]);
    let r = h.get("/api/v1/profiles", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("listProfiles", &r);
    let item = r.json["items"]
        .as_array()
        .and_then(|a| a.iter().find(|i| i["name"] == NAME))
        .cloned()
        .unwrap_or_else(|| panic!("{}", r.text()));
    item["versions"]
        .as_array()
        .and_then(|v| v.iter().find(|v| v["profile"] == PROFILE))
        .cloned()
        .unwrap_or_else(|| panic!("{}", r.text()))
}

async fn exploit(h: &Harness) -> Value {
    let vic = h.token("vic", &["viewer"]);
    let r = h.get(&format!("/api/v1/exploits/{CVE}"), &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("getExploit", &r);
    r.json
}

#[tokio::test]
async fn an_uploaded_release_fills_the_registry_and_survives_a_restart() {
    let pair = key_pair(1);
    let store = backend();
    let h = server(&store, trust(&pair)).await;

    // Nothing uploaded: nothing known.
    assert!(exploit(&h).await["title"].is_null());

    upload(&h, &signed_files(&pair)).await;
    let v = listed(&h).await;
    assert_eq!(v["signature"], "verified", "{v}");
    assert_eq!(v["gate"], "passed", "{v}");
    assert_eq!(v["digest_matches"], true, "{v}");

    let e = exploit(&h).await;
    assert_eq!(
        e["title"],
        "Illustrative path traversal in the download endpoint"
    );
    let affected = e["affected"].as_array().expect("affected");
    assert_eq!(affected[0]["product"], "Demo Gateway", "{e}");

    // The pages of the profile studio read the same record.
    let vic = h.token("vic", &["viewer"]);
    let r = h
        .get(&format!("/api/v1/profiles/{NAME}/scorecard"), &vic)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("getFidelityScorecard", &r);

    // A restart: another server on the same stores.
    drop(h);
    let h = server(&store, trust(&pair)).await;
    assert_eq!(listed(&h).await["signature"], "verified");
    assert_eq!(
        exploit(&h).await["title"],
        "Illustrative path traversal in the download endpoint"
    );
    let registry = h.app.port::<dyn ProfileRegistry>().expect("registry");
    let record = registry
        .get(&PROFILE.parse().expect("ref"))
        .await
        .expect("read")
        .expect("known");
    assert_eq!(record.vuln_packs.len(), 1);
    assert_eq!(record.vuln_packs[0].cves, vec![CVE.to_owned()]);
    assert_eq!(record.vuln_packs[0].outcome.as_deref(), Some("file_read"));
    assert_eq!(record.platform_build.as_deref(), Some("4.2.1-1187"));
    assert_eq!(record.corpus, vec!["corpus-illustrative-1".to_owned()]);
}

#[tokio::test]
async fn the_signature_follows_the_trusted_keys() {
    let pair = key_pair(1);
    let store = backend();
    let h = server(&store, trust(&pair)).await;
    upload(&h, &signed_files(&pair)).await;
    assert_eq!(listed(&h).await["signature"], "verified");
    drop(h);

    // The key is no longer trusted: kept records are derived again.
    let h = server(&store, Arc::new(BundleTrust::default())).await;
    assert_eq!(listed(&h).await["signature"], "unverified");
    drop(h);

    // Another key under the same id: the signature is wrong.
    let h = server(&store, trust(&key_pair(2))).await;
    assert_eq!(listed(&h).await["signature"], "rejected");
}

#[tokio::test]
async fn an_unsigned_release_is_absent_and_an_upload_replaces_it() {
    let pair = key_pair(3);
    let store = backend();
    let h = server(&store, trust(&pair)).await;
    upload(&h, &fixture_files()).await;
    assert_eq!(listed(&h).await["signature"], "absent");

    // The same manifest, now signed: the derived record follows the release.
    let dee = h.token("dee", &["deception"]);
    let files = signed_files(&pair);
    let body: BTreeMap<&String, String> =
        files.iter().map(|(p, b)| (p, STANDARD.encode(b))).collect();
    let r = h
        .call(
            Method::PUT,
            &format!("/api/v1/profile-versions/{PROFILE}/bundle"),
            Some(&dee),
            Some(json!({"files": body})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(listed(&h).await["signature"], "verified");
}

#[test]
fn a_bad_trust_key_is_refused() {
    assert!(BundleTrust::from_hex([("k", "abcd")]).is_err());
    assert!(BundleTrust::from_hex([("k", "zz")]).is_err());
    assert!(
        BundleTrust::from_hex(std::iter::empty())
            .expect("empty")
            .is_empty()
    );
}
