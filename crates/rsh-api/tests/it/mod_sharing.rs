//! The sharing module through the application: feeds behind guard rails, the allow-list,
//! two people for whatever leaves the organisation, the operational-security filter, and
//! arbitrary candidates that never put a protected value in a feed.

use super::common;

use std::net::IpAddr;
use std::sync::Arc;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use parking_lot::RwLock;
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_api::ids::{DisclosureId, FeedId};
use rsh_api::modules::sharing::guard::GuardPolicy;
use rsh_api::modules::sharing::model::{AllowEntry, Candidate, Feed};
use rsh_api::modules::sharing::net::Cidr;
use rsh_api::modules::sharing::opsec::{
    BUILTIN_INTERNAL_SUFFIXES, OpsecInventory, OpsecSnapshot, StaticOpsecInventory,
};
use rsh_api::modules::sharing::ports::{
    DisclosureChannel, DisclosurePackager, HoldingDisclosureChannel, MemoryDisclosurePackager,
    MemoryPublicationEngine, PublicationEngine,
};
use rsh_api::modules::sharing::taxii::TaxiiMount;
use rsh_api::store::{MemoryRepository, Repository};
use rsh_base::TestEnv;
use rsh_publish::taxii::{MemoryStore, TAXII_MEDIA_TYPE, TaxiiConfig, TaxiiWriteConfig};
use serde_json::{Value, json};

/// A decoy address (opsec inventory).
const DECOY: &str = "91.198.174.10";
/// A sensor network (opsec inventory).
const SENSOR_NET: &str = "91.198.175.0/28";
/// A sensor identity.
const SENSOR_ID: &str = "sns_01j9z3k4m5n6p7q8r9s0t1v2w3";
/// The organisation's internal domain (opsec inventory).
const INTERNAL_SUFFIX: &str = "corp.nimbus-retail.net";
/// An internal host name.
const INTERNAL_HOST: &str = "fs-paris-01.corp.nimbus-retail.net";
/// The organisation's own network (allow-list).
const OWN_NET: &str = "81.2.69.0/24";
/// A partner network (allow-list).
const PARTNER_NET: &str = "62.4.0.0/24";
/// An attacker: public, not protected, not allow-listed.
const ATTACKER: &str = "45.155.205.233";

struct World {
    h: Harness,
    engine: Arc<MemoryPublicationEngine>,
    channel: Arc<HoldingDisclosureChannel>,
    packager: Arc<MemoryDisclosurePackager>,
}

fn snapshot() -> OpsecSnapshot {
    OpsecSnapshot {
        networks: vec![DECOY.parse().unwrap(), SENSOR_NET.parse().unwrap()],
        strings: vec![SENSOR_ID.into(), "FS-PARIS-01".into()],
        internal_suffixes: vec![INTERNAL_SUFFIX.into()],
    }
}

async fn world() -> World {
    let allow: Arc<dyn Repository<AllowEntry>> =
        Arc::new(MemoryRepository::<AllowEntry>::new(10_000));
    let inventory: Arc<dyn OpsecInventory> =
        Arc::new(StaticOpsecInventory(RwLock::new(snapshot())));
    let engine = Arc::new(MemoryPublicationEngine::new(
        allow.clone(),
        inventory.clone(),
        GuardPolicy::default(),
        100_000,
    ));
    let channel = Arc::new(HoldingDisclosureChannel::default());
    let packager = Arc::new(MemoryDisclosurePackager::default());
    let (e, c, p) = (engine.clone(), channel.clone(), packager.clone());
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<dyn Repository<AllowEntry>>(allow)
            .with_port::<dyn OpsecInventory>(inventory)
            .with_port::<dyn PublicationEngine>(e)
            .with_port::<dyn DisclosureChannel>(c)
            .with_port::<dyn DisclosurePackager>(p)
    })
    .await;
    World {
        h,
        engine,
        channel,
        packager,
    }
}

fn candidate(kind: &str, value: &str) -> Value {
    json!({
        "indicator": {"kind": kind, "value": value},
        "confidence": 90,
        "first_seen": "2025-12-31T22:00:00Z",
        "last_seen": "2025-12-31T23:00:00Z",
        "expires": "2026-01-05T00:00:00Z",
        "source_class": "exploit_sprayer",
        "evidence": [{"session_id": "ses_1", "observed_at": "2025-12-31T23:00:00Z",
                      "stage": "execution"}]
    })
}

fn blocking() -> Value {
    json!({"name": "Edge block list", "purpose": "blocking",
           "kinds": ["address", "network"], "format": "plain"})
}

fn indicators() -> Value {
    json!({"name": "Indicator set", "purpose": "indicator_set",
           "kinds": ["address", "network", "domain", "url", "file_hash", "client_fingerprint"],
           "format": "stix"})
}

async fn create_feed(h: &Harness, token: &str, body: Value) -> String {
    let r = h.post("/api/v1/feeds", token, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    h.contract().check("createFeed", &r);
    r.json["id"].as_str().unwrap().to_owned()
}

async fn submit(h: &Harness, token: &str, feed: &str, entries: Vec<Value>) -> Resp {
    let r = h
        .post(
            &format!("/api/v1/feeds/{feed}/entries"),
            token,
            json!({ "entries": entries }),
        )
        .await;
    h.contract().check("addFeedEntries", &r);
    r
}

async fn api_key(h: &Harness, roles: &[&str]) -> String {
    let ada = h.token("ada", &["admin"]);
    let r = h
        .post(
            "/api/v1/admin/api-keys",
            &ada,
            json!({"name": "automation", "roles": roles}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    r.json["token"].as_str().unwrap().to_owned()
}

/// Successful audit records of `action` by `actor`.
fn audited(h: &Harness, action: &str, actor: &str) -> Vec<rsh_api::audit::AuditRecord> {
    h.audit
        .records()
        .into_iter()
        .filter(|r| {
            r.action == action
                && r.actor.id == actor
                && r.outcome == rsh_api::audit::AuditOutcome::Success
        })
        .collect()
}

fn unknown_feed() -> String {
    FeedId::generate(&TestEnv::new(common::START, 999)).to_string()
}

#[tokio::test]
async fn feeds_roles_contract_audit_and_listing() {
    let w = world().await;
    let h = &w.h;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let dee = h.token("dee", &["deception"]);

    // Refused roles.
    for t in [&vic, &dee] {
        let r = h.post("/api/v1/feeds", t, blocking()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
        assert_eq!(r.code(), "forbidden");
        c.check("createFeed", &r);
    }
    // Allowed role: created, audited, tagged.
    let r = h.post("/api/v1/feeds", &ann, blocking()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createFeed", &r);
    assert_eq!(r.json["effective_publication"], "active");
    assert_eq!(r.json["entry_count"], 0);
    assert_eq!(r.json["delivery"]["enabled"], false);
    assert_eq!(r.etag(), r.json["etag"].as_str().unwrap());
    let id = r.json["id"].as_str().unwrap().to_owned();
    let rec = audited(h, "createFeed", "user:ann");
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].object.as_ref().unwrap().id, id);
    assert!(rec[0].after.is_some());

    // Reads: every role.
    let r = h.get(&format!("/api/v1/feeds/{id}"), &vic).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("getFeed", &r);
    let r = h
        .get(&format!("/api/v1/feeds/{}", unknown_feed()), &vic)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("getFeed", &r);

    // Validation.
    for bad in [
        json!({"name": "x", "purpose": "blocking", "kinds": [], "format": "plain"}),
        json!({"name": "", "purpose": "blocking", "kinds": ["address"], "format": "plain"}),
        json!({"name": "x", "purpose": "blocking", "kinds": ["address"], "format": "plain",
               "max_ttl_secs": 10}),
        json!({"name": "x", "purpose": "blocking", "kinds": ["address"], "format": "plain",
               "surprise": true}),
        json!({"name": "x", "purpose": "blocking", "kinds": ["address"], "format": "plain",
               "recipient": "CERT"}),
        json!({"name": "x", "purpose": "blocking", "kinds": ["address"], "format": "plain",
               "audience": "external", "reason": "share"}),
    ] {
        let r = h.post("/api/v1/feeds", &ann, bad.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            r.text()
        );
        c.check("createFeed", &r);
    }

    // Pagination, filtering, sorting.
    create_feed(h, &ann, indicators()).await;
    create_feed(
        h,
        &ann,
        json!({"name": "Another block list", "purpose": "blocking",
               "kinds": ["address"], "format": "csv"}),
    )
    .await;
    let r = h.get("/api/v1/feeds?limit=2&sort=name", &vic).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listFeeds", &r);
    let names: Vec<&str> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Another block list", "Edge block list"]);
    let cursor = r.json["next_cursor"].as_str().unwrap();
    let r = h
        .get(
            &format!("/api/v1/feeds?limit=2&sort=name&cursor={cursor}"),
            &vic,
        )
        .await;
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    assert!(r.json.get("next_cursor").is_none_or(Value::is_null));
    let r = h.get("/api/v1/feeds?q=purpose:indicator_set", &vic).await;
    c.check("listFeeds", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    assert_eq!(r.json["items"][0]["format"], "stix");
    let r = h.get("/api/v1/feeds?sort=nonsense", &vic).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text());
    c.check("listFeeds", &r);
}

#[tokio::test]
async fn guard_rails_refuse_protected_and_allow_listed_values() {
    let w = world().await;
    let h = &w.h;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);

    // The allow-list: own organisation and partner networks.
    let r = h
        .post(
            "/api/v1/allow-list",
            &vic,
            json!({"category": "partner", "kind": "network", "value": PARTNER_NET, "note": "x"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    c.check("createAllowEntry", &r);
    for (cat, net) in [("own_organisation", OWN_NET), ("partner", PARTNER_NET)] {
        let r = h
            .post(
                "/api/v1/allow-list",
                &ann,
                json!({"category": cat, "kind": "network", "value": net, "note": "egress"}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        c.check("createAllowEntry", &r);
    }
    let r = h
        .post(
            "/api/v1/allow-list",
            &ann,
            json!({"category": "partner", "kind": "network", "value": "not-a-net", "note": ""}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    c.check("createAllowEntry", &r);
    let r = h.get("/api/v1/allow-list?q=category:partner", &vic).await;
    c.check("listAllowEntries", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    assert_eq!(audited(h, "createAllowEntry", "user:ann").len(), 2);

    // A blocking feed refuses every protected or allow-listed address, each with its reason.
    let feed = create_feed(h, &ann, blocking()).await;
    let values = [
        ("10.1.2.3", "protected"),        // private
        ("127.0.0.1", "protected"),       // loopback
        ("169.254.10.1", "protected"),    // link-local
        ("240.0.0.1", "protected"),       // reserved
        ("0.0.0.0", "protected"),         // this network
        ("::1", "protected"),             // IPv6 loopback
        ("fe80::1", "protected"),         // IPv6 link-local
        ("fc00::1", "protected"),         // unique local
        ("::ffff:10.0.0.1", "protected"), // mapped private
        ("192.0.2.1", "protected"),       // documentation
        (DECOY, "protected"),             // a decoy
        ("91.198.175.3", "protected"),    // a sensor network
        ("81.2.69.10", "allow_listed"),   // own organisation
        ("62.4.0.5", "allow_listed"),     // partner
        (ATTACKER, ""),                   // accepted
    ];
    let mut entries: Vec<Value> = values
        .iter()
        .map(|(v, _)| candidate("address", v))
        .collect();
    entries.push(candidate("network", "81.2.0.0/16")); // overlaps own network
    entries.push(candidate("network", "10.0.0.0/8"));
    let r = submit(h, &ann, &feed, entries).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let accepted = r.json["accepted"].as_array().unwrap();
    assert_eq!(accepted.len(), 1, "{}", r.text());
    assert_eq!(accepted[0]["index"], 14);
    let rejected = r.json["rejected"].as_array().unwrap();
    assert_eq!(rejected.len(), values.len() + 1);
    for rj in rejected {
        let i = rj["index"].as_u64().unwrap() as usize;
        let want = values.get(i).map_or("", |v| v.1);
        let got = rj["reason"].as_str().unwrap();
        match i {
            15 => assert!(got == "allow_listed" || got == "network_too_broad", "{rj}"),
            16 => assert_eq!(got, "protected", "{rj}"),
            _ => assert_eq!(got, want, "{rj}"),
        }
        assert!(!rj["detail"].as_str().unwrap().is_empty());
    }
    let rec = audited(h, "sharing.feed.publish", "user:ann");
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].detail.as_ref().unwrap()["accepted"], 1);
    assert_eq!(rec[0].detail.as_ref().unwrap()["rejected"], 16);
    let all = w.engine.all_entries().await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].value, ATTACKER);

    // Names and URLs: internal names, their parents and special-use names are protected.
    let set = create_feed(h, &ann, indicators()).await;
    let mut empty_digest = candidate(
        "file_hash",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
    empty_digest["indicator"]["algorithm"] = json!("sha256");
    let r = submit(
        h,
        &ann,
        &set,
        vec![
            candidate("domain", INTERNAL_HOST),
            candidate("domain", "nimbus-retail.net"),
            candidate("domain", "printer.local"),
            candidate("domain", "db.localhost"),
            candidate("url", "http://10.0.0.5/x"),
            candidate("url", &format!("https://{INTERNAL_HOST}/share")),
            empty_digest,
            candidate("domain", "malware-drop.xyz"),
            candidate("url", "https://malware-drop.xyz/payload.sh"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let reasons: Vec<&str> = r.json["rejected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["protected"; 7], "{}", r.text());
    assert_eq!(r.json["accepted"].as_array().unwrap().len(), 2);

    // The engine itself refuses, whoever calls it (the feeds hold the attacker address and
    // the two names accepted above, nothing more).
    let feeds = h.app.port::<dyn Repository<Feed>>().unwrap();
    let f = feeds.get(&feed).await.unwrap().unwrap().value;
    let cands: Vec<Candidate> = ["10.9.9.9", DECOY, "62.4.0.9"]
        .iter()
        .map(|v| serde_json::from_value(candidate("address", v)).unwrap())
        .collect();
    let report = w
        .engine
        .publish(&f, &cands, "user:mallory", common::env_now(&h.env))
        .await
        .unwrap();
    assert!(report.accepted.is_empty());
    assert_eq!(report.rejected.len(), 3);
    assert_eq!(w.engine.all_entries().await.len(), 3);
}

#[tokio::test]
async fn entries_validation_merge_and_listing() {
    let w = world().await;
    let h = &w.h;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let feed = create_feed(h, &ann, blocking()).await;

    // Refused role, unknown feed, request-level validation.
    let r = submit(h, &vic, &feed, vec![candidate("address", ATTACKER)]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = submit(
        h,
        &ann,
        &unknown_feed(),
        vec![candidate("address", ATTACKER)],
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = submit(h, &ann, &feed, vec![]).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let r = submit(h, &ann, &feed, vec![candidate("address", ATTACKER); 1001]).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut bad = candidate("address", ATTACKER);
    bad["confidence"] = json!(300);
    let r = submit(h, &ann, &feed, vec![bad]).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Per-entry refusals with their reasons.
    let mut no_expiry = candidate("address", "45.155.205.1");
    no_expiry["expires"] = Value::Null;
    let mut scanner = candidate("address", "45.155.205.2");
    scanner["source_class"] = json!("research_scanner");
    let mut weak = candidate("address", "45.155.205.3");
    weak["evidence"][0]["stage"] = json!("check");
    let mut unjustified = candidate("address", "45.155.205.4");
    unjustified["evidence"] = json!([]);
    let mut backwards = candidate("address", "45.155.205.5");
    backwards["first_seen"] = json!("2026-01-01T00:00:01Z");
    let mut stale = candidate("address", "45.155.205.6");
    stale["expires"] = json!("2025-12-31T23:30:00Z");
    let r = submit(
        h,
        &ann,
        &feed,
        vec![
            no_expiry,
            scanner,
            weak,
            unjustified,
            backwards,
            stale,
            candidate("network", "45.0.0.0/8"),
            candidate("domain", "malware-drop.xyz"),
            candidate("address", "not an address"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let reasons: Vec<&str> = r.json["rejected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        [
            "missing_expiry",
            "source_class_excluded",
            "insufficient_evidence",
            "no_justification",
            "invalid_times",
            "expired",
            "network_too_broad",
            "kind_not_accepted",
            "invalid_value"
        ]
    );

    // The same value twice merges into one entry.
    let r = submit(
        h,
        &ann,
        &feed,
        vec![
            candidate("address", ATTACKER),
            candidate("address", ATTACKER),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["accepted"][0]["merged"], false);
    assert_eq!(r.json["accepted"][1]["merged"], true);
    assert_eq!(r.json["entry_count"], 1);

    // Listing: pagination, sorting, filtering.
    let more: Vec<Value> = (0..5)
        .map(|i| {
            let mut c = candidate("address", &format!("45.155.206.{}", 10 + i));
            c["confidence"] = json!(50 + 10 * i);
            c
        })
        .collect();
    let r = submit(h, &ann, &feed, more).await;
    assert_eq!(r.json["accepted"].as_array().unwrap().len(), 5);
    let path = format!("/api/v1/feeds/{feed}/entries");
    let r = h
        .get(&format!("{path}?limit=2&sort=-confidence"), &vic)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("listFeedEntries", &r);
    let conf: Vec<u64> = r.json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["confidence"].as_u64().unwrap())
        .collect();
    assert_eq!(conf, [90, 90]);
    let cursor = r.json["next_cursor"].as_str().unwrap();
    let r = h
        .get(
            &format!("{path}?limit=2&sort=-confidence&cursor={cursor}"),
            &vic,
        )
        .await;
    c.check("listFeedEntries", &r);
    assert_eq!(r.json["items"][0]["confidence"], 80);
    let r = h.get(&format!("{path}?q=confidence:%3C70"), &vic).await;
    c.check("listFeedEntries", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 2);
    let r = h
        .get(&format!("{path}?q=address:45.155.206.0/24"), &vic)
        .await;
    assert_eq!(r.json["items"].as_array().unwrap().len(), 5, "{}", r.text());
    let r = h
        .get(&format!("/api/v1/feeds/{}/entries", unknown_feed()), &vic)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("listFeedEntries", &r);
    let r = h.get(&format!("/api/v1/feeds/{feed}"), &vic).await;
    assert_eq!(r.json["entry_count"], 6);
}

async fn decide(h: &Harness, path: &str, token: &str, etag: &str, verdict: &str) -> Resp {
    let headers: Vec<(&str, &str)> = if etag.is_empty() {
        vec![]
    } else {
        vec![("if-match", etag)]
    };
    h.call_with(
        Method::POST,
        path,
        Some(token),
        Some(json!({"verdict": verdict, "comment": "checked"})),
        &headers,
    )
    .await
}

#[tokio::test]
async fn external_feed_needs_two_people_and_sends_nothing() {
    let w = world().await;
    let h = &w.h;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let ivy = h.token("ivy", &["intel"]);
    let dee = h.token("dee", &["detection"]);
    let external = json!({"name": "For CERT-EU", "purpose": "indicator_set",
                          "kinds": ["address"], "format": "stix", "audience": "external",
                          "recipient": "CERT-EU", "reason": "INC-7 sharing agreement"});

    // An API key cannot ask.
    let key = api_key(h, &["analyst"]).await;
    let r = h.post("/api/v1/feeds", &key, external.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    assert_eq!(r.code(), "human_required");
    c.check("createFeed", &r);

    // A person asks; the feed is pending and delivers nothing.
    let r = h.post("/api/v1/feeds", &ann, external.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(r.json["publication"], "pending_approval");
    assert_eq!(r.json["approval"]["requested_by"], "user:ann");
    assert_eq!(r.json["delivery"]["enabled"], false);
    let id = r.json["id"].as_str().unwrap().to_owned();
    // One record per object the request writes: the approval request under the operation's
    // name, the pending feed under its own action, both naming the approval.
    let req = audited(h, "createFeed", "user:ann");
    assert_eq!(req.len(), 1);
    assert_eq!(req[0].object.as_ref().unwrap().kind, "approval");
    let rec = audited(h, "sharing.feed.request_external", "user:ann");
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].object.as_ref().unwrap().id, id);
    assert!(rec[0].approval.is_some());
    assert_eq!(rec[0].approval, req[0].approval);
    let path = format!("/api/v1/feeds/{id}/decision");
    let etag = r.etag();
    let r = submit(h, &ann, &id, vec![candidate("address", ATTACKER)]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(w.engine.sent_count(), 0);

    // The requester cannot decide; other roles are refused; ETag rules.
    let r = decide(h, &path, &ann, &etag, "approve").await;
    assert_eq!(r.code(), "self_approval_forbidden", "{}", r.text());
    c.check("decideFeedPublication", &r);
    let r = decide(h, &path, &dee, &etag, "approve").await;
    assert_eq!(r.code(), "forbidden");
    c.check("decideFeedPublication", &r);
    let r = decide(h, &path, &ivy, "", "approve").await;
    assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED);
    c.check("decideFeedPublication", &r);
    let r = decide(h, &path, &ivy, "\"feed-stale\"", "approve").await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    c.check("decideFeedPublication", &r);
    let key2 = api_key(h, &["intel"]).await;
    let r = decide(h, &path, &key2, &etag, "approve").await;
    assert_eq!(r.code(), "human_required");

    // A second person approves: delivery is switched on, and the default engine sends nothing.
    let r = decide(h, &path, &ivy, &etag, "approve").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("decideFeedPublication", &r);
    assert_eq!(r.json["publication"], "active");
    assert_eq!(r.json["approval"]["decided_by"], "user:ivy");
    assert_eq!(r.json["delivery"]["enabled"], true);
    assert_eq!(r.json["delivery"]["sent"], 0);
    assert_eq!(w.engine.sent_count(), 0);
    assert_eq!(
        audited(h, "sharing.feed.approve_external", "user:ivy").len(),
        1
    );
    let r = decide(h, &path, &ivy, &r.etag(), "approve").await;
    assert_eq!(r.code(), "approval_not_pending");
    c.check("decideFeedPublication", &r);

    // An undecided request expires; the feed then takes nothing.
    let r = h.post("/api/v1/feeds", &ann, external.clone()).await;
    let late = r.json["id"].as_str().unwrap().to_owned();
    let etag = r.etag();
    h.env.advance(std::time::Duration::from_secs(25 * 3600));
    // Tokens last an hour: sign in again.
    let ann = h.token("ann", &["analyst"]);
    let ivy = h.token("ivy", &["intel"]);
    let r = decide(
        h,
        &format!("/api/v1/feeds/{late}/decision"),
        &ivy,
        &etag,
        "approve",
    )
    .await;
    assert_eq!(r.code(), "approval_expired", "{}", r.text());
    c.check("decideFeedPublication", &r);
    let r = h.get(&format!("/api/v1/feeds/{late}"), &ann).await;
    assert_eq!(r.json["effective_publication"], "expired");
    let r = submit(h, &ann, &late, vec![candidate("address", ATTACKER)]).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());

    // A rejected request; an internal feed has nothing to decide.
    let r = h.post("/api/v1/feeds", &ann, external).await;
    let rej = r.json["id"].as_str().unwrap().to_owned();
    let r = decide(
        h,
        &format!("/api/v1/feeds/{rej}/decision"),
        &ivy,
        &r.etag(),
        "reject",
    )
    .await;
    assert_eq!(r.json["publication"], "rejected");
    assert_eq!(r.json["delivery"]["enabled"], false);
    let internal = h.post("/api/v1/feeds", &ann, blocking()).await;
    let iid = internal.json["id"].as_str().unwrap();
    let r = decide(
        h,
        &format!("/api/v1/feeds/{iid}/decision"),
        &ivy,
        &internal.etag(),
        "approve",
    )
    .await;
    assert_eq!(r.code(), "approval_not_pending");
    assert_eq!(w.engine.sent_count(), 0);
}

fn disclosure(summary: &str, include_internals: bool) -> Value {
    json!({
        "recipient": "security@vendor.example",
        "recipient_kind": "vendor",
        "title": format!("Pre-auth RCE seen against {DECOY}"),
        "summary": summary,
        "product": "Edge VPN",
        "affected_builds": ["9.1.2"],
        "protocol": "https",
        "request_base64": "R0VUIC8gSFRUUC8xLjENCg==",
        "lab_result": "Reproduced in the lab.",
        "first_seen": "2025-12-30T10:00:00Z",
        "sources": 3,
        "contact": "psirt@org.example",
        "reason": "Coordinated disclosure, INC-9",
        "include_internals": include_internals
    })
}

#[tokio::test]
async fn disclosure_needs_two_people_and_sends_nothing_by_default() {
    let w = world().await;
    let h = &w.h;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let ada = h.token("ada", &["admin"]);
    let ann = h.token("ann", &["analyst"]);
    let body = disclosure(&format!("Seen from {ATTACKER}."), false);

    let r = h.post("/api/v1/disclosures", &ann, body.clone()).await;
    assert_eq!(r.code(), "forbidden");
    c.check("createDisclosure", &r);
    let key = api_key(h, &["intel"]).await;
    let r = h.post("/api/v1/disclosures", &key, body.clone()).await;
    assert_eq!(r.code(), "human_required");
    c.check("createDisclosure", &r);
    for (field, value) in [
        ("protocol", json!("HTTP/1.1")),
        ("request_base64", json!("%%%")),
        ("title", json!("")),
        ("reason", json!("")),
    ] {
        let mut b = body.clone();
        b[field] = value;
        let r = h.post("/api/v1/disclosures", &ivy, b).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field}: {}",
            r.text()
        );
        c.check("createDisclosure", &r);
    }

    let r = h.post("/api/v1/disclosures", &ivy, body.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("createDisclosure", &r);
    assert_eq!(r.json["state"], "pending_approval");
    assert_eq!(r.json["delivery"], "not_sent");
    assert_eq!(r.json["package"]["format"], "rshoney-evidence/1");
    let files = r.json["package"]["files"].as_array().unwrap();
    assert!(
        files
            .iter()
            .all(|f| f["sha256"].as_str().unwrap().len() == 64)
    );
    let id = r.json["id"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/disclosures/{id}/decision");
    // One record per object the request writes: the approval request under the operation's
    // name, the pending disclosure under its own action, both naming the approval.
    let req = audited(h, "createDisclosure", "user:ivy");
    assert_eq!(req.len(), 1);
    assert_eq!(req[0].object.as_ref().unwrap().kind, "approval");
    let rec = audited(h, "sharing.disclosure.request", "user:ivy");
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].object.as_ref().unwrap().id, id);
    assert!(rec[0].approval.is_some());
    assert_eq!(rec[0].approval, req[0].approval);

    let r = decide(h, &path, &ivy, &r.etag(), "approve").await;
    assert_eq!(r.code(), "self_approval_forbidden");
    c.check("decideDisclosure", &r);
    let g = h.get(&format!("/api/v1/disclosures/{id}"), &ann).await;
    assert_eq!(g.status, StatusCode::OK);
    c.check("getDisclosure", &g);
    let r = decide(h, &path, &ann, &g.etag(), "approve").await;
    assert_eq!(r.code(), "forbidden");
    let r = decide(h, &path, &ada, &g.etag(), "approve").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("decideDisclosure", &r);
    assert_eq!(r.json["state"], "approved");
    assert_eq!(r.json["approval"]["decided_by"], "user:ada");
    assert_eq!(r.json["delivery"], "held");
    assert_eq!(*w.channel.held.read(), vec![id.clone()]);
    assert_eq!(
        audited(h, "sharing.disclosure.approve", "user:ada").len(),
        1
    );
    assert_eq!(
        audited(h, "sharing.disclosure.deliver", "user:ada").len(),
        1
    );

    // A rejected disclosure never reaches the channel.
    let r = h.post("/api/v1/disclosures", &ivy, body).await;
    let other = r.json["id"].as_str().unwrap().to_owned();
    let r = decide(
        h,
        &format!("/api/v1/disclosures/{other}/decision"),
        &ada,
        &r.etag(),
        "reject",
    )
    .await;
    assert_eq!(r.json["state"], "rejected");
    assert_eq!(r.json["delivery"], "not_sent");
    assert_eq!(w.channel.held.read().len(), 1);

    let r = h.get("/api/v1/disclosures?q=state:approved", &ann).await;
    c.check("listDisclosures", &r);
    assert_eq!(r.json["items"].as_array().unwrap().len(), 1);
    let r = h
        .get("/api/v1/disclosures?limit=1&sort=-requested_at", &ann)
        .await;
    c.check("listDisclosures", &r);
    assert!(r.json["next_cursor"].is_string());
    let missing = DisclosureId::generate(&TestEnv::new(common::START, 998));
    let r = h.get(&format!("/api/v1/disclosures/{missing}"), &ann).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("getDisclosure", &r);
}

#[tokio::test]
async fn opsec_filter_scrubs_what_leaves_unless_an_allowed_role_asks() {
    let w = world().await;
    let h = &w.h;
    let c = h.contract();
    let ivy = h.token("ivy", &["intel"]);
    let ada = h.token("ada", &["admin"]);
    let summary = format!(
        "The attacker {ATTACKER} hit decoy {DECOY}:443, logged by sensor {SENSOR_ID} on \
         {INTERNAL_HOST} (FS-PARIS-01) and 10.20.30.40."
    );

    // Scrubbed by default.
    let r = h
        .post("/api/v1/disclosures", &ivy, disclosure(&summary, false))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let id = r.json["id"].as_str().unwrap().to_owned();
    assert!(r.json["redactions"].as_u64().unwrap() >= 5, "{}", r.text());
    let text = r.text();
    for secret in [DECOY, SENSOR_ID, INTERNAL_HOST] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    let mut package = String::new();
    for f in ["report.md", "details.json", "custody.json", "request.txt"] {
        let bytes = w.packager.file(&id, f).await.unwrap().unwrap();
        package.push_str(&String::from_utf8_lossy(&bytes));
    }
    for secret in [
        DECOY,
        SENSOR_ID,
        INTERNAL_HOST,
        "FS-PARIS-01",
        "10.20.30.40",
    ] {
        assert!(!package.contains(secret), "{secret} left in the package");
    }
    assert!(package.contains(ATTACKER) && package.contains("[redacted]"));

    // Asking to include internals needs `deception.manage`: refused for intel, and audited.
    let r = h
        .post("/api/v1/disclosures", &ivy, disclosure(&summary, true))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    assert_eq!(r.code(), "forbidden");
    c.check("createDisclosure", &r);
    assert!(
        h.audit
            .records()
            .iter()
            .any(|a| a.actor.id == "user:ivy" && a.outcome == rsh_api::audit::AuditOutcome::Denied)
    );
    // Allowed for an administrator who says so explicitly.
    let r = h
        .post("/api/v1/disclosures", &ada, disclosure(&summary, true))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    assert_eq!(r.json["include_internals"], true);
    assert_eq!(r.json["redactions"], 0);
    let rid = r.json["id"].as_str().unwrap();
    let bytes = w.packager.file(rid, "report.md").await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains(DECOY));
}

fn is_protected(ip: IpAddr) -> bool {
    let decoys: [Cidr; 2] = [DECOY.parse().unwrap(), SENSOR_NET.parse().unwrap()];
    let allow: [Cidr; 2] = [OWN_NET.parse().unwrap(), PARTNER_NET.parse().unwrap()];
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    let special = match ip {
        IpAddr::V4(a) => {
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_documentation()
                || a.is_broadcast()
                || a.octets()[0] == 0
                || a.octets()[0] >= 240
                || (a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || (a.segments()[0] & 0xfe00) == 0xfc00
                || (a.segments()[0] & 0xffc0) == 0xfe80
                || a.segments()[0] == 0x2001 && a.segments()[1] == 0x0db8
        }
    };
    special || decoys.iter().any(|n| n.contains(ip)) || allow.iter().any(|n| n.contains(ip))
}

fn internal_name(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    BUILTIN_INTERNAL_SUFFIXES
        .iter()
        .chain([INTERNAL_SUFFIX].iter())
        .any(|s| h == *s || h.ends_with(&format!(".{s}")) || s.ends_with(&format!(".{h}")))
}

fn arb_value() -> impl Strategy<Value = (String, String)> {
    let v4 = any::<[u8; 4]>().prop_map(|o| std::net::Ipv4Addr::from(o).to_string());
    let v6 = any::<[u16; 8]>().prop_map(|s| std::net::Ipv6Addr::from(s).to_string());
    let near = prop_oneof![
        Just("10."),
        Just("127."),
        Just("169.254."),
        Just("192.168."),
        Just("172.16."),
        Just("81.2.69."),
        Just("62.4.0."),
        Just("91.198.174."),
        Just("91.198.175."),
        Just("100.64."),
        Just("224."),
        Just("255.")
    ];
    let close = (near, any::<[u8; 3]>())
        .prop_map(|(p, o)| format!("{p}{}.{}.{}", o[0], o[1], o[2]))
        .prop_map(|s| s.split('.').take(4).collect::<Vec<_>>().join("."));
    let addr = prop_oneof![v4.clone(), v6.clone(), close.clone()];
    let net = (prop_oneof![v4, v6, close], 0u8..=130).prop_map(|(a, p)| format!("{a}/{p}"));
    let label = "[a-z0-9-]{1,12}";
    let suffix = prop_oneof![
        Just(INTERNAL_SUFFIX.to_owned()),
        Just("nimbus-retail.net".to_owned()),
        Just("local".to_owned()),
        Just("internal".to_owned()),
        Just("xyz".to_owned()),
        Just("com".to_owned()),
        Just("example".to_owned()),
        Just("home.arpa".to_owned()),
        Just("".to_owned()),
    ];
    let domain = (prop::collection::vec(label, 0..3), suffix).prop_map(|(ls, s)| {
        let mut parts = ls;
        if !s.is_empty() {
            parts.push(s);
        }
        parts.join(".")
    });
    let url = (
        prop_oneof![Just("http"), Just("https"), Just("ftp"), Just("javascript")],
        prop_oneof![domain.clone(), addr.clone()],
        "[ -~]{0,20}",
    )
        .prop_map(|(s, h, p)| format!("{s}://{h}/{p}"));
    prop_oneof![
        addr.prop_map(|v| ("address".to_owned(), v)),
        net.prop_map(|v| ("network".to_owned(), v)),
        domain.prop_map(|v| ("domain".to_owned(), v)),
        url.prop_map(|v| ("url".to_owned(), v)),
        any::<String>().prop_map(|v| ("address".to_owned(), v)),
        "\\PC{0,64}".prop_map(|v| ("domain".to_owned(), v)),
        "[0-9a-fA-F]{0,70}".prop_map(|v| ("file_hash".to_owned(), v)),
    ]
}

fn arb_candidate() -> impl Strategy<Value = Value> {
    (
        arb_value(),
        prop_oneof![3 => 0u8..=100, 1 => any::<u8>()],
        prop::option::of(prop_oneof![
            Just("check"),
            Just("trigger"),
            Just("execution")
        ]),
        any::<bool>(),
        prop_oneof![
            4 => Just("exploit_sprayer"),
            1 => Just("research_scanner"),
            1 => Just("own_tooling")
        ],
        prop_oneof![3 => "ses_[a-z0-9]{1,26}", 1 => "[ -~]{0,40}"],
        prop::collection::vec("\\PC{0,20}", 0..3),
    )
        .prop_map(|((kind, value), conf, stage, honey, class, sid, tags)| {
            let mut c = candidate(&kind, &value);
            c["confidence"] = json!(conf);
            c["source_class"] = json!(class);
            c["evidence"][0]["stage"] = json!(stage);
            c["evidence"][0]["honey_credential"] = json!(honey);
            c["evidence"][0]["session_id"] = json!(sid);
            c["tags"] = json!(tags);
            if kind == "file_hash" {
                c["indicator"]["algorithm"] = json!("sha256");
            }
            c
        })
}

#[test]
fn arbitrary_candidates_never_put_a_protected_value_in_a_feed() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let w = rt.block_on(world());
    let h = &w.h;
    let ann = h.token("ann", &["analyst"]);
    let (block, set) = rt.block_on(async {
        for (cat, net) in [("own_organisation", OWN_NET), ("partner", PARTNER_NET)] {
            let r = h
                .post(
                    "/api/v1/allow-list",
                    &ann,
                    json!({"category": cat, "kind": "network", "value": net, "note": ""}),
                )
                .await;
            assert_eq!(r.status, StatusCode::CREATED);
        }
        (
            create_feed(h, &ann, blocking()).await,
            create_feed(h, &ann, indicators()).await,
        )
    });
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(128);
    let mut runner = TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    });
    let strategy = (prop::collection::vec(arb_candidate(), 1..12), any::<bool>());
    let accepted = std::sync::atomic::AtomicUsize::new(0);
    let result = runner.run(&strategy, |(cands, to_block)| {
        let feed = if to_block { &block } else { &set };
        let r = rt.block_on(submit(h, &ann, feed, cands.clone()));
        prop_assert!(r.status.as_u16() != 500, "500: {}", r.text());
        prop_assert!(
            r.status == StatusCode::OK || r.status == StatusCode::UNPROCESSABLE_ENTITY,
            "{}: {}",
            r.status,
            r.text()
        );
        if r.status == StatusCode::OK {
            let n = r.json["accepted"].as_array().map_or(0, Vec::len)
                + r.json["rejected"].as_array().map_or(0, Vec::len);
            prop_assert_eq!(n, cands.len(), "every candidate is answered: {}", r.text());
            accepted.fetch_add(
                r.json["accepted"].as_array().map_or(0, Vec::len),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        Ok(())
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    // Nothing protected ever reached a feed, and the run did publish (it is not vacuous).
    let all = rt.block_on(w.engine.all_entries());
    assert!(
        accepted.into_inner() > 0 && !all.is_empty(),
        "nothing was ever accepted"
    );
    for e in &all {
        let v = e.value.as_str();
        let host = match e.kind.as_str() {
            "url" => v
                .split("://")
                .nth(1)
                .and_then(|r| r.split(['/', '?']).next())
                .map(|h| {
                    let h = h.trim_start_matches('[');
                    match h.find(']') {
                        Some(i) => h[..i].to_owned(),
                        None => h.rsplit_once(':').map_or(h, |x| x.0).to_owned(),
                    }
                })
                .unwrap_or_default(),
            _ => v.to_owned(),
        };
        match e.kind.as_str() {
            "address" => {
                let ip: IpAddr = v.parse().unwrap();
                assert!(!is_protected(ip), "{v} published");
            }
            "network" => {
                let n: Cidr = v.parse().unwrap();
                assert!(!is_protected(n.addr()), "{v} published");
                for p in [
                    DECOY,
                    SENSOR_NET,
                    OWN_NET,
                    PARTNER_NET,
                    "10.0.0.0/8",
                    "127.0.0.0/8",
                ] {
                    assert!(!n.overlaps(&p.parse().unwrap()), "{v} overlaps {p}");
                }
            }
            "domain" | "url" => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    assert!(!is_protected(ip), "{v} published");
                } else {
                    assert!(!internal_name(&host), "{v} published");
                    assert!(host != "localhost" && !host.ends_with(".localhost"));
                }
            }
            _ => {}
        }
        assert!(!v.contains(SENSOR_ID));
    }
    assert_eq!(h.audit.verify_chain(), Ok(()));
    // Delivery outside never happened.
    assert_eq!(w.engine.sent_count(), 0);
}

#[tokio::test]
async fn request_examples_match_their_schemas() {
    let h = Harness::build(relaxed(), |b| b).await;
    let c = h.contract();
    let mut checked = 0;
    for id in [
        "createFeed",
        "addFeedEntries",
        "createAllowEntry",
        "createDisclosure",
    ] {
        let (_, _, op) = c.find(id).unwrap_or_else(|| panic!("{id} missing"));
        let Some(content) = op["requestBody"]["content"].as_object() else {
            continue;
        };
        for media in content.values() {
            if let (Some(ex), Some(s)) = (media.get("example"), media.get("schema")) {
                let errs: Vec<String> = c
                    .validator(s)
                    .iter_errors(ex)
                    .map(|e| e.to_string())
                    .collect();
                assert!(errs.is_empty(), "{id}: example invalid: {errs:?}");
                checked += 1;
            }
        }
    }
    assert!(checked >= 3, "{checked}");
}

/// A TAXII collection of the configured server.
const TAXII_COLLECTION: &str = "8a1c3d47-5b2e-4f60-9d71-2c4e6f8a0b13";

/// TAXII 2.1 under `/taxii2/`: without `[taxii]` every route is the API's own `404 not_found`
/// (problem document, request id, declared in the contract); once configured, the server
/// answers in TAXII's media type, its errors in TAXII's error form, behind the API's own
/// authentication.
#[tokio::test]
async fn taxii_is_the_apis_not_found_until_configured() {
    let h = Harness::with_config(relaxed()).await;
    let c = h.contract();
    let vic = h.token("vic", &["viewer"]);
    let objects = format!("/taxii2/intel/collections/{TAXII_COLLECTION}/objects/");
    for (method, path, op) in [
        (Method::GET, "/taxii2/", "getTaxiiDiscovery"),
        (Method::GET, "/taxii2/intel/", "getTaxiiApiRoot"),
        (Method::GET, objects.as_str(), "getTaxiiObjects"),
        (Method::POST, objects.as_str(), "addTaxiiObjects"),
    ] {
        let req = http::Request::builder()
            .method(method.clone())
            .uri(path)
            .header("authorization", format!("Bearer {vic}"))
            .header("accept", TAXII_MEDIA_TYPE)
            .header("content-type", TAXII_MEDIA_TYPE)
            .body(axum::body::Body::from(r#"{"objects":[]}"#))
            .unwrap();
        let r = h.send(req).await;
        assert_eq!(
            r.status,
            StatusCode::NOT_FOUND,
            "{method} {path}: {}",
            r.text()
        );
        assert_eq!(r.code(), "not_found", "{method} {path}");
        assert!(r.json["request_id"].is_string(), "{}", r.text());
        assert!(r.text().contains("TAXII is not configured"), "{}", r.text());
        c.check(op, &r);
    }

    let config: TaxiiConfig = serde_json::from_value(json!({
        "title": "Intelligence",
        "api_roots": [{
            "name": "intel",
            "title": "Indicators",
            "collections": [{"id": TAXII_COLLECTION, "title": "Indicators"}],
        }],
    }))
    .unwrap();
    let mount = TaxiiMount::new(
        config,
        TaxiiWriteConfig::default(),
        Vec::new(),
        Box::new(MemoryStore::new()),
        1 << 20,
    )
    .unwrap();
    let h = Harness::build(relaxed(), move |b| {
        b.with_port::<TaxiiMount>(Arc::new(mount))
    })
    .await;
    let c = h.contract();
    let vic = h.token("vic", &["viewer"]);
    let accept = [("accept", TAXII_MEDIA_TYPE)];
    let r = h
        .call_with(Method::GET, "/taxii2/", Some(&vic), None, &accept)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.headers["content-type"], TAXII_MEDIA_TYPE);
    assert_eq!(r.json["api_roots"], json!(["/taxii2/intel/"]));
    c.check("getTaxiiDiscovery", &r);
    let r = h
        .call_with(Method::GET, &objects, Some(&vic), None, &accept)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("getTaxiiObjects", &r);
    // The server's own errors keep TAXII's error form.
    let r = h
        .call_with(Method::GET, "/taxii2/nope/", Some(&vic), None, &accept)
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
    assert_eq!(r.headers["content-type"], TAXII_MEDIA_TYPE);
    assert_eq!(r.json["http_status"], "404", "{}", r.text());
    assert!(r.json["title"].is_string() && r.json.get("code").is_none());
    // No collection is writable without a configured write permission.
    let req = http::Request::builder()
        .method(Method::POST)
        .uri(&objects)
        .header("authorization", format!("Bearer {vic}"))
        .header("accept", TAXII_MEDIA_TYPE)
        .header("content-type", TAXII_MEDIA_TYPE)
        .body(axum::body::Body::from(r#"{"objects":[]}"#))
        .unwrap();
    let r = h.send(req).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    assert_eq!(r.headers["content-type"], TAXII_MEDIA_TYPE);
    // Authentication stays the API's.
    let r = h
        .call_with(Method::GET, "/taxii2/", None, None, &accept)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.code(), "unauthenticated");
    c.check("getTaxiiDiscovery", &r);
}
