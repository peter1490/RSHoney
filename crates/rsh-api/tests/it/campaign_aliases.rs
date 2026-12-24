//! An absorbed campaign identifier leads to the campaign that took it in: the row carries the
//! tag `merged_into:<name of the survivor>`, and the API follows later merges.

use super::common;

use std::sync::Arc;

use common::{Harness, relaxed};
use http::StatusCode;
use rsh_api::backend::StoreBackend;
use rsh_base::{Env, TestEnv};
use rsh_core::{CampaignId, Timestamp};
use rsh_store::state::StateStoreExt;
use rsh_store::state::model::{Campaign as CampaignRow, CampaignStatus};
use serde_json::{Value, json};

async fn campaign(
    backend: &StoreBackend,
    env: &TestEnv,
    name: &str,
    status: CampaignStatus,
    tags: &[&str],
) -> CampaignId {
    let id = CampaignId::generate(env);
    let at: Timestamp = "2025-12-30T00:00:00Z".parse().unwrap();
    let row = CampaignRow {
        id,
        name: name.to_owned(),
        status,
        summary: None,
        first_seen: at,
        last_seen: at,
        tags: tags.iter().map(|t| (*t).to_owned()).collect(),
    };
    backend
        .shared()
        .state()
        .create("system:test", &row)
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn an_absorbed_campaign_identifier_leads_to_the_one_that_took_it_in() {
    let env = Arc::new(TestEnv::new(common::START, 21));
    let backend = Arc::new(StoreBackend::memory(env.clone() as Arc<dyn Env>));
    let h = Harness::build_on(backend.clone(), relaxed(), |b| b).await;
    let ann = h.token("ann", &["analyst"]);

    // `first` was taken into `second`, which was later taken into `third`.
    use CampaignStatus::{Active, Dormant};
    let first = campaign(
        &backend,
        &env,
        "c-first",
        Dormant,
        &["vuln:CVE-2099-0001", "merged_into:c-second"],
    )
    .await;
    let second = campaign(
        &backend,
        &env,
        "c-second",
        Dormant,
        &["merged_into:c-third"],
    )
    .await;
    let third = campaign(&backend, &env, "c-third", Active, &["vuln:CVE-2099-0002"]).await;
    // The survivor named is not stored: nothing to lead to.
    let orphan = campaign(&backend, &env, "c-orphan", Dormant, &["merged_into:c-gone"]).await;
    // Two rows naming each other do not hang.
    let ring_a = campaign(
        &backend,
        &env,
        "c-ring-a",
        Dormant,
        &["merged_into:c-ring-b"],
    )
    .await;
    let ring_b = campaign(
        &backend,
        &env,
        "c-ring-b",
        Dormant,
        &["merged_into:c-ring-a"],
    )
    .await;

    let get = |id: CampaignId| {
        let h = &h;
        let ann = ann.clone();
        async move {
            let r = h.get(&format!("/api/v1/campaigns/{id}"), &ann).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text());
            h.contract().check("getCampaign", &r);
            r.json
        }
    };
    for absorbed in [first, second] {
        let c = get(absorbed).await;
        assert_eq!(c["merged_into"], json!(third.to_string()), "{c}");
        assert_eq!(c["ongoing"], false, "{c}");
    }
    let c = get(third).await;
    assert!(c.get("merged_into").is_none(), "{c}");
    assert_eq!(c["ongoing"], true, "{c}");
    assert_eq!(c["vulns"], json!(["CVE-2099-0002"]), "{c}");
    let c = get(orphan).await;
    assert!(c.get("merged_into").is_none(), "{c}");
    assert_eq!(get(ring_a).await["merged_into"], json!(ring_b.to_string()));
    assert_eq!(get(ring_b).await["merged_into"], json!(ring_a.to_string()));

    let r = h.get("/api/v1/campaigns?limit=10", &ann).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    h.contract().check("listCampaigns", &r);
    let merged: Vec<&Value> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c.get("merged_into").is_some())
        .collect();
    assert_eq!(merged.len(), 4, "{}", r.text());
}
