//! The stored report renderer records who may download a file that keeps internals before
//! the report says it is ready.

use super::common;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, relaxed};
use http::StatusCode;
use rsh_api::backend::StoreBackend;
use rsh_api::modules::reports::access::RestrictedObject;
use rsh_api::modules::sessions::marks::RecordingObject;
use rsh_api::modules::sharing::opsec::{OpsecInventory, OpsecSnapshot, StaticOpsecInventory};
use rsh_api::store::{MemoryRepository, Repository};
use rsh_base::TestEnv;
use serde_json::{Value, json};

async fn made(h: &Harness, who: &str, include_internals: bool) -> Value {
    let body = json!({"kind": "weekly_soc_digest", "format": "markdown",
                      "title": format!("Digest {include_internals}"),
                      "include_internals": include_internals});
    let r = h.post("/api/v1/reports", who, body).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let id = r.json["id"].as_str().unwrap().to_owned();
    for _ in 0..200 {
        let r = h.get(&format!("/api/v1/reports/{id}"), who).await;
        if r.json["status"]["state"] == "ready" {
            return r.json;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the report was not rendered");
}

#[tokio::test]
async fn a_file_with_internals_is_restricted_when_it_is_ready() {
    let inventory: Arc<dyn OpsecInventory> = Arc::new(StaticOpsecInventory(
        parking_lot::RwLock::new(OpsecSnapshot::default()),
    ));
    // The engines of a deployment, the stored report renderer among them.
    let backend = Arc::new(StoreBackend::memory(Arc::new(TestEnv::new(
        common::START,
        11,
    ))));
    let engines = backend.clone();
    let h = Harness::build_on(backend, relaxed(), move |b| {
        engines
            .install_engines(b)
            .with_port::<dyn OpsecInventory>(inventory)
            // A full index of recording objects stops no file the platform builds.
            .with_port::<dyn Repository<RecordingObject>>(Arc::new(MemoryRepository::new(0)))
    })
    .await;
    let dee = h.token("dee", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let restricted = h.app.port::<dyn Repository<RestrictedObject>>().unwrap();

    let plain = made(&h, &dee, false).await;
    let sha = plain["status"]["output"]["sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(restricted.get(&sha).await.unwrap().is_none());
    // The renderer registers what it builds, so the file is identified: an analyst has it.
    let r = h.get(&format!("/api/v1/objects/{sha}"), &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());

    let internal = made(&h, &dee, true).await;
    let sha = internal["status"]["output"]["sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let record = restricted.get(&sha).await.unwrap().expect("restricted");
    assert_eq!(
        record.value.report_id.to_string(),
        internal["id"].as_str().unwrap()
    );
    let r = h.get(&format!("/api/v1/objects/{sha}"), &ann).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());
}
