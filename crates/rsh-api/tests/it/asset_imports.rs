//! The stored asset inventory: exports uploaded as JSON and as CSV, the product mapping, the
//! exposure report over them and why a version could not be compared, their age, bounds,
//! permissions, the audit records, a restart and the `[inventory]` connector in its place.
//! Invented products and hosts.

use super::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use axum::body::Body;
use common::{Harness, Resp, relaxed};
use http::{Method, Request, StatusCode};
use rsh_api::audit::AuditOutcome;
use rsh_api::backend::StoreBackend;
use rsh_api::connectors::inventory::{AssetInventory, InventorySource, ProductMapping};
use rsh_api::list::{ListQuery, PageOut};
use rsh_api::modules::exploits::exposure::ExposureCorrelator;
use rsh_api::modules::exploits::imports::{
    ImportChunk, ImportLimits, InventoryState, StoredInventory,
};
use rsh_api::modules::exploits::model::ExploitRecord;
use rsh_api::modules::exploits::stats::{ExploitStats, MemoryExploitStats};
use rsh_api::modules::overview::ports::{ActivityFigures, ActivityStats};
use rsh_api::modules::profiles::model::BundleRecord;
use rsh_api::modules::profiles::ports::{MemoryProfileRegistry, ProfileRegistry};
use rsh_api::store::{Keyed, MemoryRepository, Repository, StoreError, Versioned};
use rsh_base::{BoxFuture, Env, TestEnv};
use rsh_core::Timestamp;
use serde_json::{Value, json};

const FIXTURE: &str = include_str!("../fixtures/mod-analytics/illustrative-exploits.json");
/// Affects `ExampleGate VPN` of `Example Corp` from 9.0, fixed in 9.4.2.
const EXPOSURE: &str = "/api/v1/exploits/CVE-2099-0001/exposure";
pub(crate) const IMPORTS: &str = "/api/v1/asset-inventory/imports";
const MAPPING: &str = "/api/v1/asset-inventory/product-mapping";

pub(crate) fn stats() -> Arc<MemoryExploitStats> {
    let doc: Value = serde_json::from_str(FIXTURE).unwrap();
    let stats = Arc::new(MemoryExploitStats::new(100));
    for e in doc["exploits"].as_array().unwrap() {
        stats
            .upsert(serde_json::from_value::<ExploitRecord>(e.clone()).unwrap())
            .unwrap();
    }
    stats
}

fn backend() -> Arc<StoreBackend> {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(common::START, 11));
    Arc::new(StoreBackend::memory(env))
}

async fn harness(backend: &Arc<StoreBackend>) -> Harness {
    let stats = stats();
    Harness::build_on(backend.clone(), relaxed(), move |b| {
        b.with_port::<dyn ExploitStats>(stats)
    })
    .await
}

fn mapping() -> Value {
    json!({"products": [
        {"name": "exgw", "vendor": "ExCorp", "product": "ExampleGate VPN", "as_vendor": "Example Corp"},
    ]})
}

fn export(versions: &[(&str, Option<&str>)]) -> Value {
    let assets: Vec<Value> = versions
        .iter()
        .map(|(id, version)| {
            let mut software = json!({"name": "ExGW", "vendor": "excorp"});
            if let Some(v) = version {
                software["version"] = json!(v);
            }
            json!({"id": id, "source": "inventory", "software": [software]})
        })
        .collect();
    json!({"generated_at": "2025-12-31T06:00:00Z", "assets": assets})
}

pub(crate) async fn put(h: &Harness, path: &str, token: &str, body: Value) -> Resp {
    h.call(Method::PUT, path, Some(token), Some(body)).await
}

async fn put_bytes(h: &Harness, path: &str, token: &str, media: &str, body: Vec<u8>) -> Resp {
    let req = Request::builder()
        .method(Method::PUT)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", media)
        .body(Body::from(body))
        .unwrap();
    h.send(req).await
}

pub(crate) async fn set_mapping(h: &Harness, admin: &str, body: Value) -> Resp {
    let current = h.get(MAPPING, admin).await;
    assert_eq!(current.status, StatusCode::OK, "{}", current.text());
    h.call_with(
        Method::PUT,
        MAPPING,
        Some(admin),
        Some(body),
        &[("if-match", &current.etag())],
    )
    .await
}

/// `(asset, assessment, reason)` of the report.
pub(crate) fn assets(report: &Value) -> Vec<(String, String, String)> {
    report["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["asset_id"].as_str().unwrap().to_owned(),
                a["assessment"].as_str().unwrap().to_owned(),
                a["version_unknown_reason"]
                    .as_str()
                    .unwrap_or("")
                    .to_owned(),
            )
        })
        .collect()
}

pub(crate) fn row(a: &str, b: &str, c: &str) -> (String, String, String) {
    (a.to_owned(), b.to_owned(), c.to_owned())
}

fn available(report: &Value) -> Vec<(String, bool)> {
    report["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["source"].as_str().unwrap().to_owned(),
                s["available"].as_bool().unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn an_uploaded_inventory_answers_exposure_and_survives_a_restart() {
    let backend = backend();
    let h = harness(&backend).await;
    let admin = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);

    // Nothing imported: no source answers, which is not "no exposure".
    let r = h.get(EXPOSURE, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("getExposure", &r);
    assert!(assets(&r.json).is_empty());
    assert!(available(&r.json).iter().all(|(_, a)| !a), "{}", r.text());

    // Imported before the mapping names anything: counted as unmapped, never matched.
    let document = export(&[
        ("v-fixed", Some("9.4.2")),
        ("v-affected", Some("9.4.1")),
        ("v-short", Some("9.4")),
        ("v-distro", Some("9.4.2-ubuntu1")),
        ("v-none", None),
        ("v-epoch", Some("2:9.1")),
        ("v-old", Some("8.9")),
    ]);
    let r = put(&h, &format!("{IMPORTS}/cmdb"), &admin, document.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("importAssetInventory", &r);
    assert_eq!(r.json["replaced"], false);
    assert_eq!(r.json["import"]["assets"], 7);
    assert_eq!(r.json["mapped"], 0);
    assert_eq!(r.json["unmapped"], 7);
    assert_eq!(
        r.json["unmapped_names"],
        json!([{"name": "ExGW", "vendor": "excorp"}]),
        "{}",
        r.text()
    );
    let r = h.get(EXPOSURE, &ann).await;
    assert!(assets(&r.json).is_empty(), "{}", r.text());
    assert_eq!(
        available(&r.json),
        vec![
            ("attack_surface".to_owned(), false),
            ("inventory".to_owned(), true),
            ("scanner".to_owned(), false),
        ]
    );

    // The mapping applies to what is already imported.
    let r = set_mapping(&h, &admin, mapping()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("replaceProductMapping", &r);
    assert_eq!(r.json["revision"], 1);
    let expected = vec![
        row("v-affected", "affected", ""),
        row("v-distro", "version_unknown", "unknown_suffix"),
        row("v-epoch", "version_unknown", "unreadable"),
        row("v-none", "version_unknown", "not_reported"),
    ];
    let r = h.get(EXPOSURE, &ann).await;
    h.contract().check("getExposure", &r);
    let found = assets(&r.json);
    // `9.4` is below 9.4.2 or not, depending on the part it lacks.
    let mut expected = expected.clone();
    expected.push(row("v-short", "version_unknown", "less_precise"));
    let mut found_sorted = found.clone();
    found_sorted.sort();
    expected.sort();
    assert_eq!(found_sorted, expected, "{}", r.text());
    assert_eq!(found[0].0, "v-affected", "the certain match comes first");

    // The same data after a restart.
    drop(h);
    let h = harness(&backend).await;
    let admin = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let r = h.get(EXPOSURE, &ann).await;
    let mut again = assets(&r.json);
    again.sort();
    assert_eq!(again, expected, "{}", r.text());
    let r = h.get(IMPORTS, &admin).await;
    h.contract().check("listAssetImports", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1, "{}", r.text());
    assert_eq!(r.json["items"][0]["name"], "cmdb");
    assert_eq!(r.json["items"][0]["current"], true);
    assert_eq!(r.json["items"][0]["imported_by"], "user:ada");
    let r = h.get(MAPPING, &admin).await;
    h.contract().check("getProductMapping", &r);
    assert_eq!(r.json["products"][0]["product"], "ExampleGate VPN");

    // Replaced under the same name; another name adds up.
    let r = put(
        &h,
        &format!("{IMPORTS}/cmdb"),
        &admin,
        export(&[("a1", Some("9.1"))]),
    )
    .await;
    assert_eq!(r.json["replaced"], true, "{}", r.text());
    // A finding names an asset of its own document.
    let mut other = export(&[("a1", Some("9.1")), ("a2", Some("9.2"))]);
    for asset in other["assets"].as_array_mut().unwrap() {
        asset["source"] = json!("attack_surface");
    }
    other["findings"] = json!([{"asset_id": "a1", "vuln": "cve-2099-0001"}]);
    let r = put(&h, &format!("{IMPORTS}/asm"), &admin, other).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.get(EXPOSURE, &ann).await;
    assert_eq!(
        assets(&r.json),
        vec![
            row("a1", "scanner_confirmed", ""),
            row("a2", "affected", ""),
        ],
        "{}",
        r.text()
    );
    assert!(available(&r.json).iter().all(|(_, a)| *a), "{}", r.text());

    // Deleted: its assets are gone, and with the last one so is every source.
    for name in ["asm", "cmdb"] {
        let r = h
            .call(
                Method::DELETE,
                &format!("{IMPORTS}/{name}"),
                Some(&admin),
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    }
    let r = h
        .call(
            Method::DELETE,
            &format!("{IMPORTS}/asm"),
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
    let r = h.get(EXPOSURE, &ann).await;
    assert!(assets(&r.json).is_empty());
    assert!(available(&r.json).iter().all(|(_, a)| !a), "{}", r.text());

    let actions: Vec<String> = h
        .audit
        .records()
        .into_iter()
        .filter(|a| a.action.starts_with("exposure.inventory"))
        .map(|a| a.action)
        .collect();
    for action in [
        "exposure.inventory.import",
        "exposure.inventory.mapping",
        "exposure.inventory.delete",
    ] {
        assert!(actions.iter().any(|a| a == action), "{action}: {actions:?}");
    }
}

#[tokio::test]
async fn a_csv_export_is_the_same_as_its_json_form() {
    let h = harness(&backend()).await;
    let admin = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    assert_eq!(set_mapping(&h, &admin, mapping()).await.status, 200);

    let csv = "asset_id,source,hostname,internet_facing,software,vendor,version,vuln\n\
               a1,inventory,vpn1.example.test,yes,ExGW,excorp,9.2,\n\
               a1,inventory,,,other,,1,\n\
               a2,scanner,scan.example.test,,,,,cve-2099-0001\n";
    let url = format!("{IMPORTS}/sheet/csv?generated_at=2025-12-31T06:00:00Z");
    let r = put_bytes(&h, &url, &admin, "text/csv; charset=utf-8", csv.into()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("importAssetInventoryCsv", &r);
    assert_eq!(r.json["import"]["assets"], 2);
    assert_eq!(r.json["import"]["software"], 2);
    assert_eq!(r.json["import"]["findings"], 1);
    assert_eq!(r.json["import"]["generated_at"], "2025-12-31T06:00:00Z");
    assert_eq!(r.json["mapped"], 1);
    assert_eq!(r.json["unmapped"], 1);
    let r = h.get(EXPOSURE, &ann).await;
    assert_eq!(
        assets(&r.json),
        vec![
            row("a2", "scanner_confirmed", ""),
            row("a1", "affected", ""),
        ],
        "{}",
        r.text()
    );
    assert_eq!(r.json["assets"][1]["internet_facing"], true);
    assert_eq!(r.json["assets"][1]["hostname"], "vpn1.example.test");

    // What is wrong names the line, and nothing is replaced.
    for (body, field) in [
        ("asset_id,decoy\na1,maybe\n", "line 2"),
        ("asset_id,colour\n", "line 1"),
        ("asset_id\n\"open\n", "line 2"),
    ] {
        let r = put_bytes(&h, &url, &admin, "text/csv", body.into()).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
        h.contract().check("importAssetInventoryCsv", &r);
        assert_eq!(r.json["errors"][0]["field"], field, "{}", r.text());
    }
    let r = put_bytes(&h, &url, &admin, "text/csv", vec![0xff, 0xfe]).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let r = put_bytes(&h, &url, &admin, "application/json", csv.into()).await;
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{}", r.text());
    let r = h.get(EXPOSURE, &ann).await;
    assert_eq!(assets(&r.json).len(), 2, "{}", r.text());
}

#[tokio::test]
async fn uploads_are_bounded_validated_aged_and_for_administrators() {
    let stats = stats();
    let limits = Arc::new(ImportLimits {
        body_bytes: 4096,
        assets: 3,
        total_assets: 4,
        imports: 2,
        max_age: Duration::from_secs(14 * 86_400),
        ..ImportLimits::default()
    });
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ExploitStats>(stats)
            .with_port::<ImportLimits>(limits)
    })
    .await;
    let admin = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let small = || export(&[("a1", Some("9.1"))]);

    for path in [IMPORTS, MAPPING] {
        let r = h.get(path, &ann).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.text());
    }
    let r = put(&h, &format!("{IMPORTS}/cmdb"), &ann, small()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());

    let r = put(&h, &format!("{IMPORTS}/Not%20A%20Name"), &admin, small()).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let mut bad = small();
    bad["assets"][0]["colour"] = json!("red");
    let r = put(&h, &format!("{IMPORTS}/cmdb"), &admin, bad).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let mut bad = small();
    bad["assets"][0]["id"] = json!("x".repeat(257));
    let r = put(&h, &format!("{IMPORTS}/cmdb"), &admin, bad).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let mut future = small();
    future["generated_at"] = json!("2026-03-01T00:00:00Z");
    let r = put(&h, &format!("{IMPORTS}/cmdb"), &admin, future).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let big = export(&[("a1", None), ("a2", None), ("a3", None), ("a4", None)]);
    let r = put(&h, &format!("{IMPORTS}/cmdb"), &admin, big).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    let r = put_bytes(
        &h,
        &format!("{IMPORTS}/cmdb"),
        &admin,
        "application/json",
        vec![b' '; 4097],
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.text());

    // An old export is kept and listed, but answers nothing.
    let mut old = small();
    old["generated_at"] = json!("2025-12-01T00:00:00Z");
    let r = put(&h, &format!("{IMPORTS}/old"), &admin, old).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["import"]["current"], false);
    let r = h.get(EXPOSURE, &ann).await;
    assert!(available(&r.json).iter().all(|(_, a)| !a), "{}", r.text());

    // Totals and the number of names.
    let r = put(
        &h,
        &format!("{IMPORTS}/b"),
        &admin,
        export(&[("b1", None), ("b2", None), ("b3", None)]),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = put(&h, &format!("{IMPORTS}/c"), &admin, small()).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    let r = put(
        &h,
        &format!("{IMPORTS}/old"),
        &admin,
        export(&[("o1", None), ("o2", None)]),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());

    // The mapping: validated, and concurrent changes refused.
    let r = h
        .call(Method::PUT, MAPPING, Some(&admin), Some(mapping()))
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED, "{}", r.text());
    let stale = h.get(MAPPING, &admin).await.etag();
    assert_eq!(set_mapping(&h, &admin, mapping()).await.status, 200);
    let r = h
        .call_with(
            Method::PUT,
            MAPPING,
            Some(&admin),
            Some(mapping()),
            &[("if-match", &stale)],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
    let twice = json!({"products": [
        {"name": "x", "product": "A"},
        {"name": "X", "product": "B"},
    ]});
    let r = set_mapping(&h, &admin, twice).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    // An empty mapping matches nothing and is allowed.
    let r = set_mapping(&h, &admin, json!({"products": []})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn a_configured_connector_takes_no_uploads() {
    let env: Arc<TestEnv> = Arc::new(TestEnv::new(common::START, 5));
    let connector = Arc::new(AssetInventory::new(
        InventorySource::File("/nonexistent/export.json".into()),
        ProductMapping::parse("products:\n  - name: exgw\n    product: ExampleGate VPN\n").unwrap(),
        Duration::from_secs(14 * 86_400),
        1 << 20,
        env,
    ));
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ExposureCorrelator>(connector)
    })
    .await;
    let admin = h.token("ada", &["admin"]);
    let r = put(
        &h,
        &format!("{IMPORTS}/cmdb"),
        &admin,
        export(&[("a1", Some("9.1"))]),
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    h.contract().check("importAssetInventory", &r);
    let r = set_mapping(&h, &admin, mapping()).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    let r = h.get(IMPORTS, &admin).await;
    assert_eq!(r.json["items"], json!([]), "{}", r.text());
}

/// Package versions as `rpm -q` and `dpkg -l` report them, of a build a vuln pack names
/// exactly, through the report: listed, none left out.
#[tokio::test]
async fn package_versions_of_an_affected_build_are_listed() {
    let stats = stats();
    stats
        .upsert(
            serde_json::from_value::<ExploitRecord>(json!({
                "vuln": "CVE-2099-7777", "first_seen": "2025-12-31T20:00:00Z",
                "last_seen": "2025-12-31T23:30:00Z", "sessions": 2, "sources": 1,
                "severity": "high",
                "affected": [{"product": "ExampleGate VPN",
                    "ranges": [{"introduced": "1.24.0", "last_affected": "1.24.0"}]}]
            }))
            .unwrap(),
        )
        .unwrap();
    let h = Harness::build(relaxed(), move |b| b.with_port::<dyn ExploitStats>(stats)).await;
    let admin = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    assert_eq!(set_mapping(&h, &admin, mapping()).await.status, 200);
    let document = export(&[
        ("plain", Some("1.24.0")),
        ("rpm", Some("1.24.0-1.el9")),
        ("deb", Some("1.24.0-2")),
        ("ubuntu", Some("1.24.0-6ubuntu14.4")),
        ("word", Some("1.24.0-ubuntu1")),
        ("bsd", Some("1.24.0,1")),
        ("later", Some("1.24.1-1.el9")),
    ]);
    let r = put(&h, &format!("{IMPORTS}/cmdb"), &admin, document).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.get("/api/v1/exploits/CVE-2099-7777/exposure", &ann).await;
    h.contract().check("getExposure", &r);
    let mut found = assets(&r.json);
    found.sort();
    let unsure = |a| row(a, "version_unknown", "unknown_suffix");
    assert_eq!(
        found,
        vec![
            unsure("bsd"),
            unsure("deb"),
            row("plain", "affected", ""),
            unsure("rpm"),
            unsure("ubuntu"),
            unsure("word"),
        ],
        "{}",
        r.text()
    );
}

/// The dashboard links to the report: with the ranges in the profile registry and the
/// findings naming only the product, both count the same assets.
#[tokio::test]
async fn the_dashboard_counts_what_the_report_lists() {
    struct OneVuln;
    impl ActivityStats for OneVuln {
        fn window<'a>(
            &'a self,
            _: Timestamp,
            _: Timestamp,
        ) -> BoxFuture<'a, Result<ActivityFigures, StoreError>> {
            Box::pin(async {
                Ok(ActivityFigures {
                    sessions: 5,
                    by_vuln: [("CVE-2099-8888".to_owned(), 5)].into(),
                    ..Default::default()
                })
            })
        }
    }
    let stats = stats();
    stats
        .upsert(
            serde_json::from_value::<ExploitRecord>(json!({
                "vuln": "CVE-2099-8888", "first_seen": "2025-12-31T20:00:00Z",
                "last_seen": "2025-12-31T23:30:00Z", "sessions": 5, "sources": 1,
                "severity": "high",
                "affected": [{"product": "Demo Gateway", "ranges": []}]
            }))
            .unwrap(),
        )
        .unwrap();
    let registry = Arc::new(MemoryProfileRegistry::default());
    registry.insert(
        serde_json::from_value::<BundleRecord>(json!({
            "profile": "demo@4.2.1", "bundle_sha256": "aa".repeat(32),
            "product": "Demo Gateway", "signature": {"status": "unverified"},
            "gate": {"status": "passed"},
            "vuln_packs": [{"id": "cve-2099-8888", "cves": ["CVE-2099-8888"],
                "affected_builds": ["4.2.*"], "fixed_builds": ["4.3.0"]}]
        }))
        .unwrap(),
    );
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ExploitStats>(stats)
            .with_port::<dyn ProfileRegistry>(registry)
            .with_port::<dyn ActivityStats>(Arc::new(OneVuln))
    })
    .await;
    let admin = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let r = set_mapping(
        &h,
        &admin,
        json!({"products": [{"name": "demogw", "product": "Demo Gateway"}]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let asset = |id: &str, version: &str| {
        json!({"id": id, "source": "inventory", "internet_facing": true,
               "software": [{"name": "demogw", "version": version}]})
    };
    let document = json!({"generated_at": "2025-12-31T06:00:00Z", "assets": [
        asset("fixed-1", "4.3.0"),
        asset("fixed-2", "4.3.0"),
        asset("old", "4.2.1"),
    ]});
    let r = put(&h, &format!("{IMPORTS}/cmdb"), &admin, document).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let report = h.get("/api/v1/exploits/CVE-2099-8888/exposure", &ann).await;
    assert_eq!(assets(&report.json), vec![row("old", "affected", "")]);
    let overview = h.get("/api/v1/overview", &ann).await;
    assert_eq!(overview.status, StatusCode::OK, "{}", overview.text());
    let callout = &overview.json["exposure"][0];
    assert_eq!(callout["vuln"], "CVE-2099-8888", "{}", overview.text());
    for field in ["assets", "internet_facing"] {
        assert_eq!(
            callout[field],
            report.json["summary"][field],
            "{field}: {}",
            overview.text()
        );
    }
}

#[tokio::test]
async fn an_upload_that_passes_a_bound_is_refused_and_leaves_the_report_answering() {
    let stats = stats();
    let limits = Arc::new(ImportLimits {
        assets: 3,
        total_entries: 4,
        ..ImportLimits::default()
    });
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ExploitStats>(stats)
            .with_port::<ImportLimits>(limits)
    })
    .await;
    let admin = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    assert_eq!(set_mapping(&h, &admin, mapping()).await.status, 200);
    let url = |name: &str| format!("{IMPORTS}/{name}");
    let csv = |name: &str| format!("{IMPORTS}/{name}/csv?generated_at=2025-12-31T06:00:00Z");

    // Entries, counted over every import kept: an accepted upload never breaks the report.
    let two = |a: &str, b: &str| export(&[(a, Some("9.1")), (b, Some("9.1"))]);
    let r = put(&h, &url("one"), &admin, two("a1", "a2")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let three = export(&[
        ("b1", Some("9.1")),
        ("b2", Some("9.1")),
        ("b3", Some("9.1")),
    ]);
    let r = put(&h, &url("two"), &admin, three).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    assert!(r.text().contains("4 software entries"), "{}", r.text());
    let r = put(&h, &url("two"), &admin, two("b1", "b2")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // Replacing an import counts what replaces it, not both.
    let r = put(&h, &url("two"), &admin, two("c1", "c2")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.get(EXPOSURE, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(assets(&r.json).len(), 4, "{}", r.text());

    // The bounds of one asset and of one file stop a CSV at the line that passes them.
    let mut addresses = String::from("asset_id,addresses\n");
    for i in 0..65 {
        addresses.push_str(&format!("a,10.0.0.{i}\n"));
    }
    let r = put_bytes(&h, &csv("one"), &admin, "text/csv", addresses.into()).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    assert_eq!(r.json["errors"][0]["field"], "line 66", "{}", r.text());
    let software = format!("asset_id,software\n{}", "a,x\n".repeat(1001));
    let r = put_bytes(&h, &csv("one"), &admin, "text/csv", software.into()).await;
    assert_eq!(r.json["errors"][0]["field"], "line 1002", "{}", r.text());
    let assets_csv = "asset_id\na\nb\nc\nd\n";
    let r = put_bytes(&h, &csv("one"), &admin, "text/csv", assets_csv.into()).await;
    assert_eq!(r.json["errors"][0]["field"], "line 5", "{}", r.text());

    // A date far enough ahead is still in the future.
    for when in ["2100-01-01T00:00:00Z", "9999-12-31T00:00:00Z"] {
        let r = put(
            &h,
            &url("one"),
            &admin,
            json!({"generated_at": when, "assets": []}),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{when}: {}",
            r.text()
        );
    }
}

/// An `[inventory]` export dated centuries back is as old as it says.
#[tokio::test]
async fn a_connector_export_of_long_ago_does_not_count() {
    let env: Arc<TestEnv> = Arc::new(TestEnv::new(common::START, 5));
    let file = tempfile::NamedTempFile::new().unwrap();
    let document = json!({"generated_at": "0001-01-01T00:00:00Z",
        "assets": [{"id": "a1", "source": "inventory"}]});
    std::fs::write(file.path(), document.to_string()).unwrap();
    let connector = AssetInventory::new(
        InventorySource::File(file.path().to_owned()),
        ProductMapping::parse("products:\n  - name: exgw\n    product: ExampleGate VPN\n").unwrap(),
        Duration::from_secs(14 * 86_400),
        1 << 20,
        env,
    );
    connector.refresh().await.unwrap();
    assert!(connector.valid_for().is_none());
}

/// A chunk store that takes its time.
struct Slow {
    inner: MemoryRepository<ImportChunk>,
    inserts: AtomicU32,
    /// How long a write of a part takes.
    wait: Duration,
    reads: AtomicU32,
    /// How long a read of a part takes.
    read_wait: Duration,
}

impl Slow {
    fn new(wait: Duration, read_wait: Duration) -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryRepository::new(100),
            inserts: AtomicU32::new(0),
            wait,
            reads: AtomicU32::new(0),
            read_wait,
        })
    }
}

impl Repository<ImportChunk> for Slow {
    fn get<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Versioned<ImportChunk>>, StoreError>> {
        Box::pin(async move {
            self.reads.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.read_wait).await;
            self.inner.get(id).await
        })
    }
    fn list<'a>(
        &'a self,
        q: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Keyed<ImportChunk>>, StoreError>> {
        self.inner.list(q)
    }
    fn insert<'a>(
        &'a self,
        id: &'a str,
        v: ImportChunk,
    ) -> BoxFuture<'a, Result<Versioned<ImportChunk>, StoreError>> {
        Box::pin(async move {
            self.inserts.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.wait).await;
            self.inner.insert(id, v).await
        })
    }
    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        v: ImportChunk,
    ) -> BoxFuture<'a, Result<Versioned<ImportChunk>, StoreError>> {
        self.inner.update(id, expected, v)
    }
    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.delete(id, expected)
    }
    fn scan<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<Keyed<ImportChunk>>, StoreError>> {
        self.inner.scan(limit)
    }
}

/// A request that times out while its parts are written: nothing is put in force, and nothing
/// is left.
#[tokio::test]
async fn an_upload_cut_off_by_a_timeout_leaves_no_parts() {
    let mut config = relaxed();
    config.request_timeout = Duration::from_secs(2);
    let chunks = Slow::new(Duration::from_secs(3), Duration::ZERO);
    let port = chunks.clone();
    let h = Harness::build(config, move |b| {
        b.with_port::<dyn Repository<ImportChunk>>(port)
    })
    .await;
    let admin = h.token("ada", &["admin"]);
    let r = put(
        &h,
        &format!("{IMPORTS}/cmdb"),
        &admin,
        export(&[("a1", Some("9.1"))]),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert_eq!(r.code(), "timeout", "{}", r.text());
    assert_eq!(chunks.inserts.load(Ordering::SeqCst), 1);
    // The upload goes on in its own task, sees that nobody waits, and removes the part.
    let inventory = h.app.port::<StoredInventory>().unwrap();
    for _ in 0..200 {
        let (state, _) = inventory.read().await.unwrap();
        if state.loose.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (state, _) = inventory.read().await.unwrap();
    assert!(
        state.loose.is_empty() && state.imports.is_empty(),
        "{state:?}"
    );
    assert!(chunks.scan(100).await.unwrap().is_empty());
    let imported = h
        .audit
        .records()
        .into_iter()
        .any(|a| a.action == "exposure.inventory.import" && a.outcome == AuditOutcome::Success);
    assert!(!imported, "nothing was imported");
}

/// Parts whose writer never came back (the server stopped) are removed by a later change.
#[tokio::test]
async fn parts_left_by_a_stopped_server_are_removed_later() {
    let env = Arc::new(TestEnv::new(common::START, 5));
    let state = Arc::new(MemoryRepository::<InventoryState>::new(1));
    let chunks = Arc::new(MemoryRepository::<ImportChunk>::new(100));
    let inventory = StoredInventory::new(
        state,
        chunks.clone(),
        Arc::new(ImportLimits::default()),
        env.clone(),
    );
    let document =
        || serde_json::from_value(export(&[("a1", Some("9.1"))])).expect("an export document");
    let staged = inventory.stage("cmdb", document(), "user:ada").await;
    drop(staged.expect("staged"));
    // Still being written, as far as anyone knows.
    inventory.sweep().await;
    assert_eq!(chunks.scan(100).await.unwrap().len(), 1);
    env.advance(Duration::from_secs(2 * 3600));
    inventory.sweep().await;
    assert!(chunks.scan(100).await.unwrap().is_empty());
    assert!(inventory.read().await.unwrap().0.loose.is_empty());

    // A committed import leaves none, and neither does replacing or deleting it.
    for _ in 0..2 {
        let staged = inventory.stage("cmdb", document(), "user:ada").await;
        inventory.commit(staged.expect("staged")).await.unwrap();
        assert_eq!(chunks.scan(100).await.unwrap().len(), 1);
        assert!(inventory.read().await.unwrap().0.loose.is_empty());
    }
    assert!(inventory.delete("cmdb").await.unwrap().is_some());
    assert!(chunks.scan(100).await.unwrap().is_empty());
    assert!(inventory.read().await.unwrap().0.loose.is_empty());
}

/// One asset of `prefix` with `findings` scanner findings on it.
fn scanned(prefix: &str, findings: usize) -> Value {
    let id = format!("{prefix}1");
    let findings: Vec<Value> = (0..findings)
        .map(|i| json!({"asset_id": id, "vuln": format!("CVE-2099-{:04}", i + 1)}))
        .collect();
    json!({"generated_at": "2025-12-31T06:00:00Z",
        "assets": [{"id": id, "source": "scanner"}], "findings": findings})
}

/// Scanner findings count towards the totals, in number and in bytes: two uploads that are
/// each accepted cannot together make the report fail.
#[tokio::test]
async fn findings_of_all_imports_count_towards_the_bounds() {
    let stats = stats();
    let limits = Arc::new(ImportLimits {
        total_findings: 3,
        ..ImportLimits::default()
    });
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ExploitStats>(stats)
            .with_port::<ImportLimits>(limits)
    })
    .await;
    let admin = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let url = |name: &str| format!("{IMPORTS}/{name}");

    let r = put(&h, &url("one"), &admin, scanned("a", 2)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = put(&h, &url("two"), &admin, scanned("b", 2)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    h.contract().check("importAssetInventory", &r);
    assert_eq!(r.json["errors"][0]["field"], "findings", "{}", r.text());
    assert!(r.text().contains("3 scanner findings"), "{}", r.text());
    let csv = "asset_id,source,vuln\nc1,scanner,CVE-2099-0001\nc1,scanner,CVE-2099-0002\n";
    let path = format!("{IMPORTS}/two/csv?generated_at=2025-12-31T06:00:00Z");
    let r = put_bytes(&h, &path, &admin, "text/csv", csv.into()).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    assert!(r.text().contains("3 scanner findings"), "{}", r.text());
    let r = put(&h, &url("two"), &admin, scanned("b", 1)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // Replacing an import counts what replaces it, not both.
    let r = put(&h, &url("one"), &admin, scanned("a", 2)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = h.get(EXPOSURE, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(assets(&r.json).len(), 2, "{}", r.text());

    // Their bytes are part of the estimate, not only those of the assets.
    let limits = Arc::new(ImportLimits {
        total_bytes: 4096,
        ..ImportLimits::default()
    });
    let h = Harness::build(relaxed(), move |b| b.with_port::<ImportLimits>(limits)).await;
    let admin = h.token("ada", &["admin"]);
    let r = put(&h, &url("one"), &admin, scanned("a", 2)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = put(&h, &url("two"), &admin, scanned("b", 40)).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    assert!(r.text().contains("estimated bytes"), "{}", r.text());
}

/// Two uploads that both pass the check while they are written: the second to be put in force
/// is refused then, with the bound it would pass.
#[tokio::test]
async fn uploads_at_the_same_time_cannot_pass_a_bound_together() {
    let chunks = Slow::new(Duration::from_millis(300), Duration::ZERO);
    let port = chunks.clone();
    let limits = Arc::new(ImportLimits {
        total_findings: 3,
        ..ImportLimits::default()
    });
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn Repository<ImportChunk>>(port)
            .with_port::<ImportLimits>(limits)
    })
    .await;
    let admin = h.token("ada", &["admin"]);
    // The identity provider's keys are fetched before the two requests, not by them.
    let r = h.get(IMPORTS, &admin).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let (one, two) = (format!("{IMPORTS}/one"), format!("{IMPORTS}/two"));
    let (a, b) = tokio::join!(
        put(&h, &one, &admin, scanned("a", 2)),
        put(&h, &two, &admin, scanned("b", 2)),
    );
    let mut statuses = [a.status.as_u16(), b.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 422], "{} / {}", a.text(), b.text());
    let refused = if a.status == StatusCode::OK { &b } else { &a };
    assert!(
        refused.text().contains("3 scanner findings"),
        "{}",
        refused.text()
    );
    let inventory = h.app.port::<StoredInventory>().unwrap();
    let (state, _) = inventory.read().await.unwrap();
    assert_eq!(state.imports.len(), 1, "{state:?}");
    assert!(state.loose.is_empty(), "{state:?}");
    assert_eq!(chunks.scan(100).await.unwrap().len(), 1);
}

/// Imports of one asset each, running an affected version, so that putting them together
/// reads one part for each.
async fn many_imports(h: &Harness, admin: &str, n: usize) {
    assert_eq!(set_mapping(h, admin, mapping()).await.status, 200);
    for i in 0..n {
        let id = format!("a{i}");
        let body = export(&[(&id, Some("9.1"))]);
        let r = put(h, &format!("{IMPORTS}/n{i}"), admin, body).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    }
}

/// Many first reports at once put the inventory together once, not once each.
#[tokio::test]
async fn first_reports_at_once_read_each_part_once() {
    let chunks = Slow::new(Duration::ZERO, Duration::from_millis(100));
    let port = chunks.clone();
    let stats = stats();
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn ExploitStats>(stats)
            .with_port::<dyn Repository<ImportChunk>>(port)
    })
    .await;
    let admin = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    many_imports(&h, &admin, 4).await;
    let parts = u32::try_from(chunks.scan(100).await.unwrap().len()).unwrap();
    assert_eq!(parts, 4);
    chunks.reads.store(0, Ordering::SeqCst);
    let reports = futures::future::join_all((0..8).map(|_| h.get(EXPOSURE, &ann))).await;
    for r in &reports {
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        assert_eq!(assets(&r.json).len(), 4, "{}", r.text());
    }
    assert_eq!(chunks.reads.load(Ordering::SeqCst), parts);
    // And what was put together answers the next report without a read.
    let r = h.get(EXPOSURE, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(chunks.reads.load(Ordering::SeqCst), parts);
}

/// Putting the inventory together takes longer than a request may: the request is told so,
/// and the work goes on and answers the next ones.
#[tokio::test]
async fn a_build_outlasts_the_request_that_started_it() {
    let mut config = relaxed();
    config.request_timeout = Duration::from_secs(1);
    let chunks = Slow::new(Duration::ZERO, Duration::from_millis(300));
    let port = chunks.clone();
    let stats = stats();
    let h = Harness::build(config, move |b| {
        b.with_port::<dyn ExploitStats>(stats)
            .with_port::<dyn Repository<ImportChunk>>(port)
    })
    .await;
    let admin = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    many_imports(&h, &admin, 8).await;
    chunks.reads.store(0, Ordering::SeqCst);
    let r = h.get(EXPOSURE, &ann).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert_eq!(r.code(), "timeout", "{}", r.text());
    let mut last = r;
    for _ in 0..60 {
        last = h.get(EXPOSURE, &ann).await;
        if last.status == StatusCode::OK {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(last.status, StatusCode::OK, "{}", last.text());
    assert_eq!(assets(&last.json).len(), 8, "{}", last.text());
    assert_eq!(chunks.reads.load(Ordering::SeqCst), 8, "one build only");
}

/// The record of what is imported, whose first read after the parts are named takes its
/// time: the read with which the upload is put in force.
struct SlowCommit {
    inner: MemoryRepository<InventoryState>,
    written: AtomicBool,
    slowed: AtomicBool,
    wait: Duration,
}

impl Repository<InventoryState> for SlowCommit {
    fn get<'a>(
        &'a self,
        id: &'a str,
    ) -> BoxFuture<'a, Result<Option<Versioned<InventoryState>>, StoreError>> {
        Box::pin(async move {
            if self.written.load(Ordering::SeqCst) && !self.slowed.swap(true, Ordering::SeqCst) {
                tokio::time::sleep(self.wait).await;
            }
            self.inner.get(id).await
        })
    }
    fn list<'a>(
        &'a self,
        q: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Keyed<InventoryState>>, StoreError>> {
        self.inner.list(q)
    }
    fn insert<'a>(
        &'a self,
        id: &'a str,
        v: InventoryState,
    ) -> BoxFuture<'a, Result<Versioned<InventoryState>, StoreError>> {
        Box::pin(async move {
            let out = self.inner.insert(id, v).await;
            self.written.store(true, Ordering::SeqCst);
            out
        })
    }
    fn update<'a>(
        &'a self,
        id: &'a str,
        expected: u64,
        v: InventoryState,
    ) -> BoxFuture<'a, Result<Versioned<InventoryState>, StoreError>> {
        self.inner.update(id, expected, v)
    }
    fn delete<'a>(&'a self, id: &'a str, expected: u64) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.delete(id, expected)
    }
    fn scan<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<Keyed<InventoryState>>, StoreError>> {
        self.inner.scan(limit)
    }
}

/// A request that times out just before its upload is put in force: it is not.
#[tokio::test]
async fn an_upload_cut_off_before_the_last_write_is_not_put_in_force() {
    let mut config = relaxed();
    config.request_timeout = Duration::from_secs(1);
    let state = Arc::new(SlowCommit {
        inner: MemoryRepository::new(1),
        written: AtomicBool::new(false),
        slowed: AtomicBool::new(false),
        wait: Duration::from_secs(3),
    });
    let chunks = Slow::new(Duration::ZERO, Duration::ZERO);
    let (record, parts) = (state.clone(), chunks.clone());
    let h = Harness::build(config, move |b| {
        b.with_port::<dyn Repository<InventoryState>>(record)
            .with_port::<dyn Repository<ImportChunk>>(parts)
    })
    .await;
    let admin = h.token("ada", &["admin"]);
    let r = put(
        &h,
        &format!("{IMPORTS}/cmdb"),
        &admin,
        export(&[("a1", Some("9.1"))]),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert_eq!(r.code(), "timeout", "{}", r.text());
    assert!(
        state.slowed.load(Ordering::SeqCst),
        "the commit was not reached"
    );
    let inventory = h.app.port::<StoredInventory>().unwrap();
    for _ in 0..200 {
        let (state, _) = inventory.read().await.unwrap();
        if state.loose.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (now, _) = inventory.read().await.unwrap();
    assert!(now.loose.is_empty() && now.imports.is_empty(), "{now:?}");
    assert!(chunks.scan(100).await.unwrap().is_empty());
}
