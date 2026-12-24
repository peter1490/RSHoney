//! The stored asset inventory: exports uploaded as JSON and as CSV, the product mapping, the
//! exposure report over them and why a version could not be compared, their age, bounds,
//! permissions, the audit records, a restart and the `[inventory]` connector in its place.
//! Invented products and hosts.

use super::common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use common::{Harness, Resp, relaxed};
use http::{Method, Request, StatusCode};
use rsh_api::backend::StoreBackend;
use rsh_api::connectors::inventory::{AssetInventory, InventorySource, ProductMapping};
use rsh_api::modules::exploits::exposure::ExposureCorrelator;
use rsh_api::modules::exploits::imports::ImportLimits;
use rsh_api::modules::exploits::model::ExploitRecord;
use rsh_api::modules::exploits::stats::{ExploitStats, MemoryExploitStats};
use rsh_base::{Env, TestEnv};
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
