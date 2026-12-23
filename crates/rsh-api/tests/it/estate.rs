//! The asset inventory behind exposure correlation: an export read from a file or an HTTPS
//! endpoint, only mapped product names matched, decoys and aged entries left out, the report
//! of a vulnerability, the severity input for the alert stage, and what happens when the
//! export is wrong or old. Invented products and hosts.

use super::common;
use super::json_server;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{Harness, relaxed};
use http::StatusCode;
use rsh_api::backend::estate::{ESTATE_NAMESPACE, EstateRecord, InventoryRefresher};
use rsh_api::connectors::inventory::{
    AssetInventory, ImportError, ImportReport, InventorySource, ProductMapping,
};
use rsh_api::deploy::DeployConfig;
use rsh_api::modules::exploits::exposure::ExposureCorrelator;
use rsh_api::modules::exploits::model::ExploitRecord;
use rsh_api::modules::exploits::stats::{ExploitStats, MemoryExploitStats};
use rsh_base::{Env, TestEnv};
use rsh_core::ports::ActorStateStore;
use rsh_core::ports::memory::{ActorStateLimits, MemoryActorStateStore};
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("../fixtures/mod-analytics/illustrative-exploits.json");
const DAYS: Duration = Duration::from_secs(86_400);

const MAPPING: &str = "products:
  - name: exgw
    vendor: ExCorp
    product: ExampleGate VPN
    as_vendor: Example Corp
  - name: exmail
    product: ExampleMail
";

fn export() -> Value {
    let gw = |version: Option<&str>| match version {
        Some(v) => json!({"name": "ExGW", "vendor": "excorp", "version": v}),
        None => json!({"name": "exgw", "vendor": "ExCorp"}),
    };
    json!({
        "generated_at": "2025-12-31T06:00:00Z",
        "assets": [
            {"id": "a1", "source": "inventory", "hostname": "vpn1.example.test",
             "internet_facing": true, "owner": "network-team",
             "software": [gw(Some("9.2")), {"name": "something-else", "version": "1"}]},
            {"id": "a2", "source": "attack_surface", "hostname": "vpn2.example.test",
             "software": [gw(None)]},
            {"id": "a3", "source": "inventory", "software": [gw(Some("9.5"))]},
            {"id": "a4", "source": "inventory", "decoy": true, "software": [gw(Some("9.2"))]},
            {"id": "a5", "source": "inventory", "last_seen": "2025-11-01T00:00:00Z",
             "software": [gw(Some("9.2"))]},
            // The catalogue's own name, which the mapping does not list: never guessed.
            {"id": "a6", "source": "inventory",
             "software": [{"name": "ExampleGate VPN", "version": "9.2"}]},
            {"id": "a7", "source": "scanner", "hostname": "scan.example.test"}
        ],
        "findings": [{"asset_id": "a7", "vuln": "cve-2099-0001"}]
    })
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("estate-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn write(&self, file: &str, text: &str) -> PathBuf {
        let p = self.0.join(file);
        std::fs::write(&p, text).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn env() -> Arc<TestEnv> {
    Arc::new(TestEnv::new(common::START, 5))
}

fn inventory(source: InventorySource, env: Arc<TestEnv>) -> Arc<AssetInventory> {
    Arc::new(AssetInventory::new(
        source,
        ProductMapping::parse(MAPPING).unwrap(),
        14 * DAYS,
        1 << 20,
        env,
    ))
}

/// The fixture's vulnerabilities, and one affecting a product the mapping says nothing of.
fn stats() -> Arc<MemoryExploitStats> {
    let doc: Value = serde_json::from_str(FIXTURE).unwrap();
    let stats = Arc::new(MemoryExploitStats::new(100));
    let all = doc["exploits"].as_array().unwrap();
    for e in all {
        stats
            .upsert(serde_json::from_value::<ExploitRecord>(e.clone()).unwrap())
            .unwrap();
    }
    let mut unmapped = all[0].clone();
    unmapped["vuln"] = json!("CVE-2099-0444");
    unmapped["affected"] = json!([{"product": "Unmapped Appliance"}]);
    stats
        .upsert(serde_json::from_value::<ExploitRecord>(unmapped).unwrap())
        .unwrap();
    stats
}

async fn harness(inventory: Arc<AssetInventory>) -> Harness {
    let stats = stats();
    Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ExploitStats>(stats)
            .with_port::<dyn ExposureCorrelator>(inventory)
    })
    .await
}

fn assets(report: &Value) -> Vec<(&str, &str)> {
    report["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["asset_id"].as_str().unwrap(),
                a["assessment"].as_str().unwrap(),
            )
        })
        .collect()
}

fn available(report: &Value) -> Vec<(&str, bool)> {
    report["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["source"].as_str().unwrap(),
                s["available"].as_bool().unwrap(),
            )
        })
        .collect()
}

async fn record(docs: &MemoryActorStateStore, vuln: &str) -> Option<EstateRecord> {
    docs.get(ESTATE_NAMESPACE, vuln)
        .await
        .unwrap()
        .map(|b| serde_json::from_slice(&b).unwrap())
}

#[tokio::test]
async fn a_file_export_feeds_the_exposure_report_and_the_severity_input() {
    let dir = Dir::new("file");
    let path = dir.write("export.json", &export().to_string());
    let env = env();
    let inv = inventory(InventorySource::File(path.clone()), env.clone());
    let h = harness(inv.clone()).await;
    let ana = h.token("ana", &["analyst"]);
    let url = "/api/v1/exploits/CVE-2099-0001/exposure";

    // Nothing imported yet: no source answers, which is not "no exposure".
    let r = h.get(url, &ana).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(assets(&r.json).is_empty());
    assert!(available(&r.json).iter().all(|(_, a)| !a), "{}", r.text());

    let docs = Arc::new(MemoryActorStateStore::new(
        env.clone() as Arc<dyn Env>,
        ActorStateLimits::default(),
    ));
    let refresher = InventoryRefresher::new(inv.clone(), Some(docs.clone()), env.clone());
    let pass = refresher.pass(h.app.state()).await;
    assert_eq!(
        pass.imported,
        Some(ImportReport {
            assets: 6,
            aged_out: 1,
            mapped: 4,
            unmapped: 2,
            findings: 1,
        })
    );

    let r = h.get(url, &ana).await;
    h.contract().check("getExposure", &r);
    assert_eq!(
        assets(&r.json),
        vec![
            ("a7", "scanner_confirmed"),
            ("a1", "affected"),
            ("a2", "version_unknown"),
        ],
        "{}",
        r.text()
    );
    assert_eq!(r.json["assets"][1]["owner"], "network-team");
    assert_eq!(r.json["assets"][1]["product"], "ExampleGate VPN");
    assert_eq!(
        available(&r.json),
        vec![
            ("attack_surface", true),
            ("inventory", true),
            ("scanner", true)
        ]
    );
    assert_eq!(r.json["sources"][0]["as_of"], "2025-12-31T06:00:00Z");

    // What the alert stage is told. Version unknown is not counted as exposed.
    let gw = record(&docs, "CVE-2099-0001").await.unwrap();
    assert_eq!(
        (gw.product_run, gw.exposed_assets, gw.internet_facing_assets),
        (true, 2, 1)
    );
    // Mapped, and no asset runs it.
    let mail = record(&docs, "CVE-2099-0002").await.unwrap();
    assert_eq!((mail.product_run, mail.exposed_assets), (false, 0));
    // Nothing says what this one runs as: unknown, not absent.
    assert_eq!(record(&docs, "CVE-2099-0444").await, None);

    // A broken export leaves the one in force, until it is too old.
    std::fs::write(&path, "{").unwrap();
    assert!(matches!(inv.refresh().await, Err(ImportError::Invalid(_))));
    assert_eq!(assets(&h.get(url, &ana).await.json).len(), 3);
    env.advance(14 * DAYS);
    let r = h.get(url, &ana).await;
    assert!(assets(&r.json).is_empty(), "{}", r.text());
    assert!(available(&r.json).iter().all(|(_, a)| !a));
    // The severity input expired with it.
    assert_eq!(record(&docs, "CVE-2099-0001").await, None);
}

#[tokio::test]
async fn an_export_that_breaks_the_rules_is_refused() {
    let dir = Dir::new("rules");
    let env = env();
    let path = dir.write("export.json", "");
    let inv = inventory(InventorySource::File(path.clone()), env);
    let asset = |extra: Value| {
        let mut a = json!({"id": "a1", "source": "inventory"});
        for (k, v) in extra.as_object().unwrap() {
            a[k] = v.clone();
        }
        json!({"generated_at": "2025-12-31T06:00:00Z", "assets": [a]})
    };
    let mut unknown_member = export();
    unknown_member["assets"][0]["hostnames"] = json!([]);
    let mut dangling = export();
    dangling["findings"][0]["asset_id"] = json!("nobody");
    let mut future = export();
    future["generated_at"] = json!("2026-02-01T00:00:00Z");
    for bad in [
        unknown_member,
        dangling,
        future,
        asset(json!({"hostname": "a\u{1}b"})),
        asset(json!({"owner": "x".repeat(300)})),
        asset(json!({"source": "guess"})),
        json!([]),
    ] {
        std::fs::write(&path, bad.to_string()).unwrap();
        assert!(
            matches!(inv.refresh().await, Err(ImportError::Invalid(_))),
            "{bad}"
        );
    }
    std::fs::write(&path, vec![b' '; (1 << 20) + 1]).unwrap();
    assert!(matches!(inv.refresh().await, Err(ImportError::Read(_))));
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(inv.refresh().await, Err(ImportError::Read(_))));
    assert_eq!(inv.valid_for(), None);

    for bad in [
        "products: []",
        "products:\n  - name: a\n    product: b\n  - name: A\n    product: c\n",
        "products:\n  - name: ''\n    product: b\n",
        "products:\n  - name: a\n    product: b\n    guess: true\n",
        "not yaml: [",
    ] {
        assert!(ProductMapping::parse(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn an_https_export_is_fetched_with_the_token_under_the_given_authority() {
    let body = export().to_string().into_bytes();
    let server = json_server::serve(Arc::new(move |r| match r.target.as_str() {
        "/export" if r.header("authorization") == "Bearer s3cret" => (200, body.clone()),
        "/moved" => (302, Vec::new()),
        _ => (401, Vec::new()),
    }))
    .await;
    let dir = Dir::new("https");
    let mapping = dir.write("mapping.yaml", MAPPING);
    let ca = dir.write("ca.pem", &server.pem);
    let token = dir.write("token", "s3cret\n");
    let config = |url: &str, ca_file: Option<&PathBuf>| -> DeployConfig {
        let mut c = DeployConfig::default();
        // Without stores, `validate` would fail before it reads any section.
        c.dev.memory_stores = true;
        c.inventory.url = Some(url.to_owned());
        c.inventory.mapping_file = Some(mapping.clone());
        c.inventory.token_file = Some(token.clone());
        c.inventory.ca_file = ca_file.cloned();
        c
    };
    let build = |c: DeployConfig| c.inventory.build(env() as Arc<dyn Env>);

    let inv = build(config(&server.url("/export"), Some(&ca)))
        .unwrap()
        .unwrap();
    assert_eq!(inv.refresh().await.unwrap().findings, 1);
    let seen = server.take();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "GET");

    // A redirect is not followed; a certificate nobody vouches for is not accepted.
    let moved = build(config(&server.url("/moved"), Some(&ca)))
        .unwrap()
        .unwrap();
    assert!(matches!(moved.refresh().await, Err(ImportError::Read(_))));
    let untrusted = build(config(&server.url("/export"), None))
        .unwrap()
        .unwrap();
    assert!(matches!(
        untrusted.refresh().await,
        Err(ImportError::Read(_))
    ));
    assert_eq!(
        server.take().len(),
        1,
        "only the redirect reached the server"
    );

    // What the configuration refuses.
    config(&server.url("/export"), None).validate().unwrap();
    assert!(build(DeployConfig::default()).unwrap().is_none());
    let mut bad = Vec::new();
    bad.push(config("http://inventory.example.test/export", None));
    let mut c = config(&server.url("/export"), None);
    c.inventory.mapping_file = None;
    bad.push(c);
    let mut c = config(&server.url("/export"), None);
    c.inventory.path = Some(mapping.clone());
    bad.push(c);
    let mut c = config(&server.url("/export"), None);
    c.inventory.max_age_days = 0;
    bad.push(c);
    let mut c = DeployConfig::default();
    c.dev.memory_stores = true;
    c.inventory.mapping_file = Some(mapping.clone());
    bad.push(c);
    for c in bad {
        assert!(c.validate().is_err(), "{:?}", c.inventory);
        assert!(build(c).is_err());
    }
}
