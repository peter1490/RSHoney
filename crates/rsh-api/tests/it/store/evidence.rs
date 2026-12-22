//! Evidence packages of cases on the storage adapters: the archive is written to the object
//! store with a hash per file and the custody record, `downloadObject` serves it under
//! `evidence.download` as a package, and a second application on the same stores still knows it.

use super::common;

use std::sync::Arc;

use common::{Harness, relaxed};
use http::StatusCode;
use rsh_api::backend::StoreBackend;
use rsh_api::backend::objects::BuiltObject;
use rsh_api::modules::cases::archive::StoreEvidencePackager;
use rsh_api::modules::cases::ports::{EvidenceJob, EvidencePackager};
use rsh_api::store::MemoryRepository;
use rsh_base::TestEnv;
use rsh_core::Sha256Digest;
use rsh_core::ports::ObjectStore;
use rsh_publish::package::{read_archive, verify_package};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The application as the binary wires it on `backend`.
async fn start(backend: &Arc<StoreBackend>) -> Harness {
    let b = backend.clone();
    Harness::build_on(backend.clone(), relaxed(), move |x| b.install_engines(x)).await
}

/// What one export left behind.
pub(crate) struct Exported {
    pub path: String,
    pub manifest: Value,
    pub archive: Sha256Digest,
}

/// Opens a case with a note, exports its evidence and downloads the archive.
pub(crate) async fn export_and_download(h: &Harness) -> Exported {
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let r = h
        .post("/api/v1/cases", &ann, json!({"title": "Sprayer"}))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let id = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(
            &format!("/api/v1/cases/{id}/items"),
            &ann,
            json!({"kind": "note", "text": "Seen from two networks."}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let r = h
        .post(
            &format!("/api/v1/cases/{id}/evidence-exports"),
            &ann,
            json!({"reason": "Police complaint, INC-12"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    h.contract().check("exportCaseEvidence", &r);
    assert_eq!(r.json["status"]["state"], "ready", "{}", r.text());
    let manifest = r.json["status"]["manifest"].clone();
    let xid = r.json["id"].as_str().unwrap().to_owned();
    let archive =
        Sha256Digest::parse(r.json["status"]["archive_sha256"].as_str().unwrap()).unwrap();
    let size = r.json["status"]["archive_size"].as_u64().unwrap();

    // Without `evidence.download` the archive is not served, known hash or not.
    let object = format!("/api/v1/objects/{}", archive.to_hex());
    let r = h.get(&object, &vic).await;
    assert_eq!(r.code(), "forbidden", "{}", r.text());

    let r = h.get(&object, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(Sha256Digest::of(&r.bytes), archive);
    assert_eq!(r.bytes.len() as u64, size);
    assert_eq!(
        r.headers.get("content-type").unwrap(),
        "application/octet-stream"
    );

    // The archive checks out by itself, and every file is the one the API's manifest names.
    verify_package(&r.bytes).unwrap();
    let files = read_archive(&r.bytes).unwrap();
    let get = |name: &str| {
        files
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, b)| b.clone())
            .unwrap_or_else(|| panic!("{name} is not in the archive"))
    };
    let listed = manifest["files"].as_array().unwrap();
    let names: Vec<&str> = listed.iter().map(|f| f["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["case.json", "items/0001-note.json", "custody.json"]);
    for f in listed {
        let bytes = get(f["name"].as_str().unwrap());
        assert_eq!(f["sha256"], hex::encode(Sha256::digest(&bytes)));
        assert_eq!(f["size"], bytes.len());
    }
    let custody: Value = serde_json::from_slice(&get("custody.json")).unwrap();
    let actions: Vec<&str> = custody
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["opened", "exported"]);
    assert_eq!(custody[1]["actor"], "user:ann");
    assert_eq!(custody[1]["note"], "Police complaint, INC-12");
    let note: Value = serde_json::from_slice(&get("items/0001-note.json")).unwrap();
    assert_eq!(note["item"]["text"], "Seen from two networks.");

    Exported {
        path: format!("/api/v1/cases/{id}/evidence-exports/{xid}"),
        manifest,
        archive,
    }
}

/// The export and its archive as a later process sees them.
pub(crate) async fn still_there(h: &Harness, x: &Exported) {
    let ann = h.token("ann", &["analyst"]);
    let r = h.get(&x.path, &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("getCaseEvidenceExport", &r);
    assert_eq!(r.json["status"]["manifest"], x.manifest);
    assert_eq!(r.json["status"]["archive_sha256"], x.archive.to_hex());
    let r = h
        .get(&format!("/api/v1/objects/{}", x.archive.to_hex()), &ann)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(Sha256Digest::of(&r.bytes), x.archive);
}

#[tokio::test]
async fn an_evidence_package_is_stored_served_and_survives_a_restart() {
    let env = Arc::new(TestEnv::new(common::START, 7));
    let backend = Arc::new(StoreBackend::memory(env));
    let h = start(&backend).await;
    let x = export_and_download(&h).await;

    // The download is audited as that of a package, the refusal as a denial.
    let downloads: Vec<_> = h
        .audit
        .records()
        .into_iter()
        .filter(|r| r.object.as_ref().is_some_and(|o| o.kind == "object"))
        .collect();
    let served = downloads
        .iter()
        .find(|r| r.actor.id == "user:ann" && r.detail.is_some())
        .expect("the download is audited");
    assert_eq!(served.detail.as_ref().unwrap()["kind"], "package");
    assert_eq!(
        served.detail.as_ref().unwrap()["sha256"],
        x.archive.to_hex()
    );
    drop(h);

    let h = start(&backend).await;
    still_there(&h, &x).await;
}

#[tokio::test]
async fn a_package_over_the_bound_is_reported_as_failed_not_as_ready() {
    let env = Arc::new(TestEnv::new(common::START, 7));
    let backend = Arc::new(StoreBackend::memory(env));
    let objects: Arc<dyn ObjectStore> = backend.buckets().captures.clone();
    let jobs = Arc::new(MemoryRepository::<EvidenceJob>::new(10));
    let built = Arc::new(MemoryRepository::<BuiltObject>::new(10));
    let packager: Arc<dyn EvidencePackager> =
        Arc::new(StoreEvidencePackager::new(objects, jobs, built.clone()).with_max_bytes(1024));
    let h = Harness::build_on(backend.clone(), relaxed(), move |b| {
        b.with_port::<dyn EvidencePackager>(packager)
    })
    .await;
    let ann = h.token("ann", &["analyst"]);
    let r = h.post("/api/v1/cases", &ann, json!({"title": "Big"})).await;
    let id = r.json["id"].as_str().unwrap().to_owned();
    let r = h
        .post(
            &format!("/api/v1/cases/{id}/evidence-exports"),
            &ann,
            json!({"reason": "Legal"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    h.contract().check("exportCaseEvidence", &r);
    assert_eq!(r.json["status"]["state"], "failed", "{}", r.text());
    assert!(r.json["status"]["manifest"].is_null());
    assert!(r.json["status"]["archive_sha256"].is_null());
    assert!(
        r.json["status"]["detail"]
            .as_str()
            .unwrap()
            .contains("larger than the bound"),
        "{}",
        r.text()
    );
}
