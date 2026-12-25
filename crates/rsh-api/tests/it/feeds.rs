//! What a firewall or a TAXII client reads: feed keys, the plain list, withdrawal and editing,
//! and the feeds served as TAXII collections.

use super::common;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, Resp, relaxed};
use http::{Method, StatusCode};
use rsh_api::backend::StoreBackend;
use rsh_api::ids::FeedId;
use rsh_api::list::{ListQuery, PageOut};
use rsh_api::modules::artifacts::model::Tlp;
use rsh_api::modules::reports::schedule::ReportScheduler;
use rsh_api::modules::sharing::model::{Feed, PublishedEntry};
use rsh_api::modules::sharing::ports::PipelineFeeds;
use rsh_api::modules::sharing::taxii::{CollectionPermission, TaxiiMount};
use rsh_base::{BoxFuture, TestEnv};
use rsh_publish::taxii::{TAXII_MEDIA_TYPE, TaxiiConfig, TaxiiWriteConfig};
use serde_json::{Value, json};

/// Two public addresses nothing protects.
const ONE: &str = "45.155.205.233";
const TWO: &str = "45.155.205.234";
/// A configured collection clients may write to.
const WRITTEN: &str = "8a1c3d47-5b2e-4f60-9d71-2c4e6f8a0b13";

fn candidate(value: &str, kind: &str) -> Value {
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

async fn feed(h: &Harness, token: &str, format: &str) -> String {
    let r = h
        .post(
            "/api/v1/feeds",
            token,
            json!({"name": format!("Edge {format}"), "purpose": "blocking",
                   "kinds": ["address", "network"], "format": format}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    r.json["id"].as_str().unwrap().to_owned()
}

async fn publish(h: &Harness, token: &str, feed: &str, values: &[&str]) {
    let entries: Vec<Value> = values.iter().map(|v| candidate(v, "address")).collect();
    let r = h
        .post(
            &format!("/api/v1/feeds/{feed}/entries"),
            token,
            json!({ "entries": entries }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["rejected"], json!([]), "{}", r.text());
}

/// A new key of `feed`: (identifier, token).
async fn key(h: &Harness, token: &str, feed: &str) -> (String, String) {
    let r = h
        .post(
            &format!("/api/v1/feeds/{feed}/keys"),
            token,
            json!({"name": "edge firewall"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    h.contract().check("createFeedKey", &r);
    assert!(!r.text().contains("secret"), "{}", r.text());
    (
        r.json["key"]["id"].as_str().unwrap().to_owned(),
        r.json["token"].as_str().unwrap().to_owned(),
    )
}

/// The list of `feed` as its key reads it.
async fn list(h: &Harness, key: &str, feed: &str) -> Resp {
    let r = h.get(&format!("/api/v1/feeds/{feed}/list"), key).await;
    h.contract().check("getFeedList", &r);
    r
}

async fn lines(h: &Harness, key: &str, feed: &str) -> Vec<String> {
    let r = list(h, key, feed).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    r.text().lines().map(str::to_owned).collect()
}

fn audited(h: &Harness, action: &str, actor: &str) -> usize {
    h.audit
        .records()
        .into_iter()
        .filter(|r| {
            r.action == action
                && r.actor.id == actor
                && r.outcome == rsh_api::audit::AuditOutcome::Success
        })
        .count()
}

/// The `ETag` of a resource and the answer of the read.
async fn read(h: &Harness, token: &str, path: &str) -> (String, Resp) {
    let r = h.get(path, token).await;
    assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text());
    (r.etag(), r)
}

#[tokio::test]
async fn a_feed_key_reads_its_feed_and_nothing_else() {
    let h = Harness::with_config(relaxed()).await;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let id = feed(&h, &ann, "plain").await;
    let other = feed(&h, &ann, "csv").await;
    publish(&h, &ann, &id, &[TWO, ONE]).await;
    let keys = format!("/api/v1/feeds/{id}/keys");

    // Without the permission, or as a machine, no key.
    let r = h.post(&keys, &vic, json!({"name": "x"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let r = h.get(&keys, &vic).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let ada = h.token("ada", &["admin"]);
    let machine = h
        .post(
            "/api/v1/admin/api-keys",
            &ada,
            json!({"name": "automation", "roles": ["analyst"]}),
        )
        .await;
    assert_eq!(machine.status, StatusCode::CREATED, "{}", machine.text());
    let machine = machine.json["token"].as_str().unwrap().to_owned();
    let r = h.post(&keys, &machine, json!({"name": "x"})).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    assert_eq!(r.code(), "human_required");
    c.check("createFeedKey", &r);

    let (key_id, token) = key(&h, &ann, &id).await;
    assert!(token.starts_with("rshf_"), "{token}");
    assert_eq!(audited(&h, "sharing.feed.key.create", "user:ann"), 1);
    let (_, listed) = read(&h, &ann, &keys).await;
    c.check("listFeedKeys", &listed);
    assert_eq!(listed.json["items"].as_array().unwrap().len(), 1);
    assert!(!listed.text().contains("secret"), "{}", listed.text());

    // The list: sorted, one value per line, revalidated on every poll.
    let r = list(&h, &token, &id).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.text(), format!("{ONE}\n{TWO}\n"));
    assert_eq!(r.headers["content-type"], "text/plain; charset=utf-8");
    assert_eq!(r.headers["cache-control"], "private, no-cache");
    let tag = r.etag();
    let path = format!("/api/v1/feeds/{id}/list");
    let r = h
        .call_with(
            Method::GET,
            &path,
            Some(&token),
            None,
            &[("if-none-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    assert!(r.bytes.is_empty());
    assert_eq!(r.etag(), tag);
    // As the password of Basic authentication.
    let basic = {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD.encode(format!("fw:{token}"));
        format!("Basic {b}")
    };
    let r = h
        .call_with(Method::GET, &path, None, None, &[("authorization", &basic)])
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // One type of value only, on request.
    let r = h.get(&format!("{path}?kind=network"), &token).await;
    assert_eq!((r.status, r.text().as_str()), (StatusCode::OK, ""));
    for bad in ["kind=nonsense", "token=abc"] {
        let r = h.get(&format!("{path}?{bad}"), &token).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.text());
    }

    // No other feed, no other route, and no other credential on this one.
    let r = list(&h, &token, &other).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    assert!(
        h.audit.records().iter().any(|a| a.action == "getFeedList"
            && a.outcome == rsh_api::audit::AuditOutcome::Denied
            && a.actor.id == format!("feedkey:{key_id}")),
        "the refusal is not audited"
    );
    for route in [
        "/api/v1/feeds",
        &format!("/api/v1/feeds/{id}/entries"),
        "/taxii2/",
    ] {
        let r = h.get(route, &token).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{route}: {}", r.text());
    }
    for credential in [&ann, &machine, &ada] {
        let r = list(&h, credential, &id).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    }
    let r = h.call(Method::GET, &path, None, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(
        r.headers["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Basic ")
    );
    let forged = format!("{}A", &token[..token.len() - 1]);
    if forged != token {
        let r = list(&h, &forged, &id).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    }

    // Revoked: the key reads nothing any more.
    let one = format!("{keys}/{key_id}");
    let r = h.call(Method::DELETE, &one, Some(&vic), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let r = h.call(Method::DELETE, &one, Some(&ann), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    assert_eq!(audited(&h, "sharing.feed.key.revoke", "user:ann"), 1);
    let r = list(&h, &token, &id).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    let r = h.call(Method::DELETE, &one, Some(&ann), None).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());

    // Expiry.
    let r = h
        .post(
            &keys,
            &ann,
            json!({"name": "short", "expires_at": "2026-01-01T00:30:00Z"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let short = r.json["token"].as_str().unwrap().to_owned();
    assert_eq!(list(&h, &short, &id).await.status, StatusCode::OK);
    h.env.advance(Duration::from_secs(3600));
    let r = list(&h, &short, &id).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text());
    assert_eq!(r.code(), "token_expired");
    let ann = h.token("ann", &["analyst"]);
    for bad in ["2025-12-31T00:00:00Z", "2099-01-01T00:00:00Z"] {
        let r = h
            .post(&keys, &ann, json!({"name": "x", "expires_at": bad}))
            .await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
}

#[tokio::test]
async fn a_withdrawal_takes_effect_at_the_next_poll() {
    let h = Harness::with_config(relaxed()).await;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let id = feed(&h, &ann, "plain").await;
    publish(&h, &ann, &id, &[ONE, TWO, "45.155.205.235"]).await;
    let (_, token) = key(&h, &ann, &id).await;
    assert_eq!(lines(&h, &token, &id).await.len(), 3);
    let before = list(&h, &token, &id).await.etag();

    // Withdrawing needs the permission and a reason, and says what it did.
    let withdraw = format!("/api/v1/feeds/{id}/entries/withdraw");
    let body = json!({"keys": [format!("address:{ONE}"), "address:45.155.205.9"],
                      "reason": "a partner's gateway"});
    let r = h.post(&withdraw, &vic, body.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    let r = h
        .post(
            &withdraw,
            &ann,
            json!({"keys": [format!("address:{ONE}")], "reason": " "}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    assert_eq!(lines(&h, &token, &id).await.len(), 3);
    let r = h.post(&withdraw, &ann, body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("withdrawFeedEntries", &r);
    assert_eq!(r.json["withdrawn"], json!([format!("address:{ONE}")]));
    assert_eq!(r.json["not_found"], json!(["address:45.155.205.9"]));
    assert_eq!(r.json["unannounced"], json!([]));
    assert_eq!(r.json["entry_count"], 2);
    assert_eq!(audited(&h, "sharing.feed.entries.withdraw", "user:ann"), 1);
    let path = format!("/api/v1/feeds/{id}/list");
    let r = h
        .call_with(
            Method::GET,
            &path,
            Some(&token),
            None,
            &[("if-none-match", &before)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "the list changed");
    assert_eq!(r.text(), format!("{TWO}\n45.155.205.235\n"));

    // The allow-list applies to what is already published.
    let r = h
        .post(
            "/api/v1/allow-list",
            &ann,
            json!({"category": "partner", "kind": "network", "value": format!("{TWO}/32")}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let allow = format!("/api/v1/allow-list/{}", r.json["id"].as_str().unwrap());
    let tag = r.etag();
    assert_eq!(lines(&h, &token, &id).await, ["45.155.205.235"]);
    // Changing and removing the entry: permission, precondition, audit.
    let change = json!({"value": "45.155.205.235/32", "note": "moved"});
    for (method, body) in [
        (Method::PATCH, Some(change.clone())),
        (Method::DELETE, None),
    ] {
        let r = h
            .call_with(
                method.clone(),
                &allow,
                Some(&vic),
                body.clone(),
                &[("if-match", &tag)],
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{method}: {}", r.text());
        let r = h
            .call(method.clone(), &allow, Some(&ann), body.clone())
            .await;
        assert_eq!(r.status, StatusCode::PRECONDITION_REQUIRED, "{method}");
        let r = h
            .call_with(
                method.clone(),
                &allow,
                Some(&ann),
                body,
                &[("if-match", "\"stale\"")],
            )
            .await;
        assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{method}");
    }
    let r = h
        .call_with(
            Method::PATCH,
            &allow,
            Some(&ann),
            Some(change),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("updateAllowEntry", &r);
    assert_eq!(r.json["value"], "45.155.205.235/32");
    assert_eq!(audited(&h, "sharing.allow.update", "user:ann"), 1);
    assert_eq!(lines(&h, &token, &id).await, [TWO]);
    let tag = r.etag();
    let r = h
        .call_with(
            Method::DELETE,
            &allow,
            Some(&ann),
            None,
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    assert_eq!(audited(&h, "sharing.allow.delete", "user:ann"), 1);
    assert_eq!(lines(&h, &token, &id).await, [TWO, "45.155.205.235"]);

    // Shortening an entry's life.
    let entry = format!("/api/v1/feeds/{id}/entry?key=address:{TWO}");
    let (tag, got) = read(&h, &vic, &entry).await;
    c.check("getFeedEntry", &got);
    assert_eq!(got.json["value"], TWO);
    let patch = |token: &str, tag: &str, body: Value| {
        let (entry, token, tag) = (entry.clone(), token.to_owned(), tag.to_owned());
        let h = &h;
        async move {
            h.call_with(
                Method::PATCH,
                &entry,
                Some(&token),
                Some(body),
                &[("if-match", &tag)],
            )
            .await
        }
    };
    let soon = json!({"expires": "2026-01-01T00:10:00Z"});
    let r = patch(&vic, &tag, soon.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    for bad in [
        json!({"expires": "2025-12-31T00:00:00Z"}),
        json!({"expires": "2026-03-01T00:00:00Z"}),
        json!({"confidence": 101}),
        json!({"tags": ["has a space"]}),
    ] {
        let r = patch(&ann, &tag, bad.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            r.text()
        );
    }
    let r = patch(&ann, &tag, soon.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("updateFeedEntry", &r);
    assert_eq!(audited(&h, "sharing.feed.entry.update", "user:ann"), 1);
    let r = patch(&ann, &tag, soon).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED, "{}", r.text());
    assert_eq!(lines(&h, &token, &id).await.len(), 2);
    h.env.advance(Duration::from_secs(11 * 60));
    assert_eq!(lines(&h, &token, &id).await, ["45.155.205.235"]);

    // Changing the feed's rules, then deleting it.
    let one = format!("/api/v1/feeds/{id}");
    let (tag, _) = read(&h, &ann, &one).await;
    for (method, body) in [
        (Method::PATCH, Some(json!({"min_confidence": 95}))),
        (Method::DELETE, None),
    ] {
        let r = h
            .call_with(
                method.clone(),
                &one,
                Some(&vic),
                body,
                &[("if-match", &tag)],
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{method}: {}", r.text());
    }
    let r = h
        .call_with(
            Method::PATCH,
            &one,
            Some(&ann),
            Some(json!({"min_confidence": 95})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("updateFeed", &r);
    assert_eq!(audited(&h, "sharing.feed.update", "user:ann"), 1);
    assert_eq!(lines(&h, &token, &id).await, Vec::<String>::new());
    let tag = r.etag();
    let r = h
        .call_with(
            Method::PATCH,
            &one,
            Some(&ann),
            Some(json!({"min_confidence": 0})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(lines(&h, &token, &id).await.len(), 1);
    let tag = r.etag();
    let r = h
        .call_with(
            Method::DELETE,
            &one,
            Some(&ann),
            None,
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text());
    assert_eq!(audited(&h, "sharing.feed.delete", "user:ann"), 1);
    assert_eq!(h.get(&one, &ann).await.status, StatusCode::NOT_FOUND);
    // Whoever still polls it stops blocking what it held.
    let r = list(&h, &token, &id).await;
    assert_eq!((r.status, r.text().as_str()), (StatusCode::OK, ""));
}

#[tokio::test]
async fn an_external_feed_shows_nothing_before_it_is_approved_and_widens_never() {
    let h = Harness::with_config(relaxed()).await;
    let c = h.contract();
    let ann = h.token("ann", &["analyst"]);
    let ian = h.token("ian", &["intel"]);
    let r = h
        .post(
            "/api/v1/feeds",
            &ann,
            json!({"name": "CERT", "purpose": "blocking", "kinds": ["address"],
                   "format": "plain", "audience": "external", "recipient": "CERT-X",
                   "reason": "agreed exchange"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let id = r.json["id"].as_str().unwrap().to_owned();
    let keys = format!("/api/v1/feeds/{id}/keys");
    let r = h.post(&keys, &ann, json!({"name": "recipient"})).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text());
    c.check("createFeedKey", &r);
    let (tag, got) = read(&h, &ann, &format!("/api/v1/feeds/{id}")).await;
    assert_eq!(got.json["effective_publication"], "pending_approval");
    let r = h
        .call_with(
            Method::POST,
            &format!("/api/v1/feeds/{id}/decision"),
            Some(&ian),
            Some(json!({"verdict": "approve"})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let (_, token) = key(&h, &ann, &id).await;
    assert_eq!(list(&h, &token, &id).await.status, StatusCode::OK);

    let one = format!("/api/v1/feeds/{id}");
    let (tag, _) = read(&h, &ann, &one).await;
    for widen in [
        json!({"kinds": ["address", "url"]}),
        json!({"min_confidence": 0}),
        json!({"max_entries": 1_000_000}),
        json!({"format": "csv"}),
    ] {
        let r = h
            .call_with(
                Method::PATCH,
                &one,
                Some(&ann),
                Some(widen.clone()),
                &[("if-match", &tag)],
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{widen}: {}", r.text());
    }
    let r = h
        .call_with(
            Method::PATCH,
            &one,
            Some(&ann),
            Some(json!({"name": "CERT exchange"})),
            &[("if-match", &tag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["name"], "CERT exchange");
}

/// A TAXII server with one collection the `intel.write` permission may write to.
pub(crate) fn taxii_mount() -> Arc<TaxiiMount> {
    let config: TaxiiConfig = serde_json::from_value(json!({
        "title": "Intelligence",
        "api_roots": [{
            "name": "intel",
            "title": "Indicators",
            "collections": [{"id": WRITTEN, "title": "Submissions"}],
        }],
    }))
    .unwrap();
    let permissions: Vec<CollectionPermission> = serde_json::from_value(json!([
        {"root": "intel", "collection": WRITTEN, "write": "intel.write"}
    ]))
    .unwrap();
    Arc::new(TaxiiMount::new(config, TaxiiWriteConfig::default(), permissions, 1 << 20).unwrap())
}

async fn taxii(h: &Harness, token: &str, path: &str) -> Resp {
    h.call_with(
        Method::GET,
        &format!("/taxii2/intel/{path}"),
        Some(token),
        None,
        &[("accept", TAXII_MEDIA_TYPE)],
    )
    .await
}

async fn taxii_add(h: &Harness, token: &str, collection: &str, objects: Value) -> Resp {
    let req = http::Request::builder()
        .method(Method::POST)
        .uri(format!("/taxii2/intel/collections/{collection}/objects/"))
        .header("authorization", format!("Bearer {token}"))
        .header("accept", TAXII_MEDIA_TYPE)
        .header("content-type", TAXII_MEDIA_TYPE)
        .body(axum::body::Body::from(
            serde_json::to_vec(&json!({ "objects": objects })).unwrap(),
        ))
        .unwrap();
    h.send(req).await
}

fn indicators_of(r: &Resp) -> Vec<Value> {
    r.json["objects"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|o| o["type"] == "indicator")
        .collect()
}

/// Every indicator leaves with a marking whose definition comes with it, and the rest reads
/// as STIX 2.1. (rsh-publish's validator reads the objects its own feeds render, which carry
/// markings by reference only, so the definitions are set aside for it.)
fn valid_bundle(objects: &Value) {
    let (definitions, objects): (Vec<Value>, Vec<Value>) = objects
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .partition(|o| o["type"] == "marking-definition");
    for o in objects.iter().filter(|o| o["type"] == "indicator") {
        let refs = o["object_marking_refs"].as_array().unwrap();
        assert!(!refs.is_empty(), "{o}");
        for m in refs {
            assert!(
                definitions.iter().any(|d| d["id"] == *m),
                "{m}: {definitions:?}"
            );
        }
    }
    let bundle = serde_json::to_vec(&json!({
        "type": "bundle",
        "id": "bundle--2f9b3a1e-7c44-4a57-9b0e-1b9f4c2d8a10",
        "objects": objects,
    }))
    .unwrap();
    let violations = rsh_publish::format::stix::validate_bundle(&bundle);
    assert!(violations.is_empty(), "{violations:?}");
}

#[tokio::test]
async fn feeds_are_taxii_collections_and_written_objects_survive_a_restart() {
    let env = Arc::new(TestEnv::new(common::START, 11));
    let backend = Arc::new(StoreBackend::memory(env));
    let mount = taxii_mount();
    let m = mount.clone();
    let h = Harness::build_on(backend.clone(), relaxed(), move |b| {
        b.with_port::<TaxiiMount>(m)
    })
    .await;
    let ann = h.token("ann", &["analyst"]);
    let vic = h.token("vic", &["viewer"]);
    let ian = h.token("ian", &["intel"]);
    let id = feed(&h, &ann, "stix").await;
    let plain = feed(&h, &ann, "plain").await;
    publish(&h, &ann, &id, &[ONE, TWO]).await;
    let uuid = id.parse::<FeedId>().unwrap().uuid().to_string();
    let plain_uuid = plain.parse::<FeedId>().unwrap().uuid().to_string();

    // A feed of format `stix` is a collection; the others are not.
    let r = taxii(&h, &vic, "collections/").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let collections = r.json["collections"].as_array().unwrap();
    let of = |uuid: &str| collections.iter().find(|c| c["id"] == uuid);
    assert!(of(&plain_uuid).is_none(), "{}", r.text());
    let mine = of(&uuid).expect("the feed is a collection");
    assert_eq!(
        (&mine["can_read"], &mine["can_write"]),
        (&json!(true), &json!(false))
    );

    let objects = format!("collections/{uuid}/objects/");
    let r = taxii(&h, &vic, &objects).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    valid_bundle(&r.json["objects"]);
    let served = indicators_of(&r);
    assert_eq!(served.len(), 2, "{}", r.text());
    assert!(served.iter().all(|o| o.get("revoked").is_none()));
    let of_one = served
        .iter()
        .find(|o| o["pattern"].as_str().unwrap().contains(ONE))
        .unwrap()
        .clone();
    // Nobody writes into a feed's collection, not even with the write permission.
    let r = taxii_add(&h, &ian, &uuid, json!([of_one])).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());

    // A client that polls from here on learns of the withdrawal.
    h.env.advance(Duration::from_secs(60));
    let poll = "?added_after=2026-01-01T00:00:30Z";
    let r = taxii(&h, &vic, &format!("{objects}{poll}")).await;
    assert_eq!(indicators_of(&r).len(), 0, "{}", r.text());
    let r = h
        .post(
            &format!("/api/v1/feeds/{id}/entries/withdraw"),
            &ann,
            json!({"keys": [format!("address:{ONE}")], "reason": "wrong"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = taxii(&h, &vic, &format!("{objects}{poll}")).await;
    let news = indicators_of(&r);
    assert_eq!(news.len(), 1, "{}", r.text());
    assert_eq!(news[0]["id"], of_one["id"]);
    assert_eq!(news[0]["revoked"], true);
    assert!(news[0]["modified"].as_str() > of_one["modified"].as_str());
    valid_bundle(&taxii(&h, &vic, &objects).await.json["objects"]);
    // Published again, it is a new object: a revoked one is never versioned again.
    publish(&h, &ann, &id, &[ONE]).await;
    let all = indicators_of(&taxii(&h, &vic, &objects).await);
    let again: Vec<&Value> = all
        .iter()
        .filter(|o| o["pattern"] == of_one["pattern"] && o.get("revoked").is_none())
        .collect();
    assert_eq!(again.len(), 1, "{all:?}");
    assert_ne!(again[0]["id"], of_one["id"]);

    // The allow-list revokes too.
    h.env.advance(Duration::from_secs(60));
    let r = h
        .post(
            "/api/v1/allow-list",
            &ann,
            json!({"category": "partner", "kind": "network", "value": format!("{TWO}/32")}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    let news = indicators_of(
        &taxii(
            &h,
            &vic,
            &format!("{objects}?added_after=2026-01-01T00:01:30Z"),
        )
        .await,
    );
    assert!(
        news.iter()
            .any(|o| o["pattern"].as_str().unwrap().contains(TWO) && o["revoked"] == true),
        "{news:?}"
    );

    // What clients write is kept: another process on the same stores serves it.
    let object = json!({"type": "indicator", "spec_version": "2.1",
        "id": "indicator--0c5b1a7e-93d2-4b8f-a1c4-6e2d9f0b3a55",
        "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z",
        "pattern": "[ipv4-addr:value = '45.155.205.233']", "pattern_type": "stix",
        "valid_from": "2026-01-01T00:00:00Z"});
    let r = taxii_add(&h, &vic, WRITTEN, json!([object])).await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "no write permission: {}",
        r.text()
    );
    let r = taxii_add(&h, &ian, WRITTEN, json!([object])).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let status = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(audited(&h, "addTaxiiObjects", "user:ian"), 1);
    drop(h);
    let second = Harness::build_on(backend, relaxed(), move |b| {
        b.with_port::<TaxiiMount>(mount)
    })
    .await;
    let ian = second.token("ian", &["intel"]);
    let r = taxii(&second, &ian, &format!("collections/{WRITTEN}/objects/")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["objects"][0]["id"], object["id"], "{}", r.text());
    let r = taxii(&second, &ian, &format!("status/{status}/")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.json["success_count"], 1, "{}", r.text());
}

/// Publication, key, list and withdrawal on `first`; the list and the written TAXII object as
/// `second`, another application on the same stores, serves them.
#[allow(dead_code)]
pub(crate) async fn round_trip(first: &Harness, second: &Harness) {
    let ann = first.token("ann", &["analyst"]);
    let ian = first.token("ian", &["intel"]);
    let id = feed(first, &ann, "stix").await;
    publish(first, &ann, &id, &[ONE, TWO]).await;
    let (_, token) = key(first, &ann, &id).await;
    let r = first
        .post(
            &format!("/api/v1/feeds/{id}/entries/withdraw"),
            &ann,
            json!({"keys": [format!("address:{ONE}")], "reason": "wrong"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(lines(second, &token, &id).await, [TWO]);
    let uuid = id.parse::<FeedId>().unwrap().uuid().to_string();
    let vic = second.token("vic", &["viewer"]);
    let r = taxii(second, &vic, &format!("collections/{uuid}/objects/")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(
        indicators_of(&r)
            .iter()
            .filter(|o| o["revoked"] == true)
            .count(),
        1,
        "{}",
        r.text()
    );
    let object = json!({"type": "indicator", "spec_version": "2.1",
        "id": "indicator--4d1f0e7a-2b8c-4a91-8e35-0c7b9a6d2f14",
        "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z",
        "pattern": "[ipv4-addr:value = '45.155.205.233']", "pattern_type": "stix",
        "valid_from": "2026-01-01T00:00:00Z"});
    let r = taxii_add(first, &ian, WRITTEN, json!([object])).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text());
    let r = taxii(second, &vic, &format!("collections/{WRITTEN}/objects/")).await;
    assert_eq!(r.json["objects"][0]["id"], object["id"], "{}", r.text());
}

/// A feed consumer is outside the company: no refusal on the routes they use says what
/// product answered, while the API's own users keep the problem types the console reads.
#[tokio::test]
async fn refusals_on_partner_routes_do_not_name_the_product() {
    let h = Harness::with_config(relaxed()).await;
    let ann = h.token("ann", &["analyst"]);
    let id = feed(&h, &ann, "plain").await;
    let (_, token) = key(&h, &ann, &id).await;
    let list = format!("/api/v1/feeds/{id}/list");
    let cases = [
        (Method::GET, list.clone(), None),
        (Method::GET, list.clone(), Some("nonsense")),
        (
            Method::GET,
            format!("{list}?kind=nonsense"),
            Some(token.as_str()),
        ),
        (Method::POST, list.clone(), Some(token.as_str())),
        (Method::GET, format!("{list}/more"), None),
        (Method::GET, "/taxii2/".to_owned(), None),
        (Method::GET, "/taxii2/".to_owned(), Some(ann.as_str())),
        (Method::GET, "/taxii2".to_owned(), None),
        (Method::GET, "/taxii2/a/b/c/d/e/f/".to_owned(), None),
    ];
    for (method, path, credential) in cases {
        let r = h.call(method.clone(), &path, credential, None).await;
        let what = format!("{method} {path}: {} {}", r.status, r.text());
        assert!(
            r.status.is_client_error() || r.status.is_server_error(),
            "{what}"
        );
        assert_eq!(r.json["type"], "about:blank", "{what}");
        let headers = format!("{:?}", r.headers).to_lowercase();
        assert!(!r.text().to_lowercase().contains("rshoney"), "{what}");
        assert!(!headers.contains("rshoney"), "{what}: {headers}");
    }

    let unknown = FeedId::generate(&TestEnv::new(common::START, 999));
    let r = h.get(&format!("/api/v1/feeds/{unknown}"), &ann).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text());
    assert_eq!(
        r.json["type"],
        "urn:rshoney:problem:not_found",
        "{}",
        r.text()
    );
    let r = h.call(Method::GET, "/api/v1/feeds", None, None).await;
    assert_eq!(r.headers["www-authenticate"], "Bearer realm=\"api\"");
}

/// The pipeline's feeds as the port gives them: every feed, and those it publishes.
#[derive(Default)]
struct Pipeline {
    feeds: parking_lot::Mutex<Vec<Feed>>,
    unpublished: parking_lot::Mutex<Vec<Feed>>,
    entries: Vec<PublishedEntry>,
}

impl Pipeline {
    fn feed(name: &str, tlp: &str) -> Feed {
        serde_json::from_value(json!({
            "id": FeedId::generate(&TestEnv::new(common::START, name.len() as u64)),
            "name": name, "purpose": "indicator_set",
            "kinds": ["address", "client_fingerprint"], "format": "stix", "audience": "internal",
            "min_confidence": 0, "max_ttl_secs": 604800, "max_entries": 100,
            "publication": "active", "created_by": "system:workers",
            "created_at": "2025-12-31T00:00:00Z", "tlp": tlp, "origin": "pipeline",
        }))
        .unwrap()
    }

    fn entry(feed: &Feed, kind: &str, value: &str, tlp: Option<&str>) -> PublishedEntry {
        let mut v = json!({
            "feed_id": feed.id, "key": format!("{kind}:{value}"), "kind": kind, "value": value,
            "confidence": 90, "first_seen": "2025-12-31T22:00:00Z",
            "last_seen": "2025-12-31T23:00:00Z", "expires": "2026-01-05T00:00:00Z",
            "source_class": "exploit_sprayer", "honey_credential": false, "tags": [],
            "vulns": [], "sessions": [], "session_count": 1,
            "published_at": "2025-12-31T23:00:00Z", "published_by": "system:workers",
            "updated_at": "2025-12-31T23:00:00Z",
        });
        if kind == "client_fingerprint" {
            v["method"] = json!("ja4");
        }
        if let Some(t) = tlp {
            v["tlp"] = json!(t);
        }
        serde_json::from_value(v).unwrap()
    }
}

impl PipelineFeeds for Pipeline {
    fn feeds(&self) -> BoxFuture<'_, Result<Vec<Feed>, String>> {
        Box::pin(async move {
            let mut all = self.feeds.lock().clone();
            all.extend(self.unpublished.lock().clone());
            Ok(all)
        })
    }

    fn collections(&self) -> BoxFuture<'_, Result<Vec<Feed>, String>> {
        Box::pin(async move { Ok(self.feeds.lock().clone()) })
    }

    fn entries<'a>(
        &'a self,
        _: FeedId,
        _: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<PublishedEntry>, String>> {
        Box::pin(async { Err("not listed in this test".to_owned()) })
    }

    fn count(&self, feed: FeedId) -> BoxFuture<'_, Result<u64, String>> {
        Box::pin(
            async move { Ok(self.entries.iter().filter(|e| e.feed_id == feed).count() as u64) },
        )
    }

    fn all(
        &self,
        feed: FeedId,
        _: usize,
    ) -> BoxFuture<'_, Result<Option<Vec<PublishedEntry>>, String>> {
        Box::pin(async move {
            Ok(Some(
                self.entries
                    .iter()
                    .filter(|e| e.feed_id == feed)
                    .cloned()
                    .collect(),
            ))
        })
    }
}

/// The server's start: its report scheduler makes one pass, which settles the partner names.
async fn start_up(h: &Harness) {
    Arc::new(ReportScheduler)
        .run(
            h.app.state().clone(),
            Duration::from_secs(3600),
            tokio::time::sleep(Duration::from_millis(200)),
        )
        .await;
}

/// What partners read: the pipeline's published feeds are collections, every indicator carries
/// the TLP marking definition of the STIX specification (AMBER+STRICT, which it lacks, is
/// marked RED), and a new installation names nothing after the platform, while one that
/// already had feeds keeps the name its partners matched on.
#[tokio::test]
async fn partner_collections_are_marked_and_named_neutrally() {
    const WHITE: &str = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9";
    const RED: &str = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed";
    const AMBER: &str = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82";
    for old in [false, true] {
        let feed = Pipeline::feed("Sprayers", "amber");
        let off = Pipeline::feed("Kept inside", "amber");
        let pipeline = Arc::new(Pipeline {
            entries: vec![
                Pipeline::entry(&feed, "address", ONE, None),
                Pipeline::entry(
                    &feed,
                    "client_fingerprint",
                    "t13d1516h2_8daaf6152771",
                    Some("amber_strict"),
                ),
                Pipeline::entry(&feed, "address", TWO, Some("clear")),
            ],
            ..Pipeline::default()
        });
        if old {
            pipeline.feeds.lock().push(feed.clone());
        }
        let p = pipeline.clone();
        let h = Harness::build(relaxed(), move |b| {
            b.with_port::<TaxiiMount>(taxii_mount())
                .with_port::<dyn PipelineFeeds>(p)
        })
        .await;
        start_up(&h).await;
        // Feeds written later do not make a new installation an old one.
        pipeline.unpublished.lock().push(off.clone());
        if !old {
            pipeline.feeds.lock().push(feed.clone());
        }
        let vic = h.token("vic", &["viewer"]);
        let r = taxii(&h, &vic, "collections/").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let ids: Vec<&Value> = r.json["collections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| &c["id"])
            .collect();
        let uuid = feed.id.uuid().to_string();
        assert!(ids.contains(&&json!(uuid)), "{}", r.text());
        assert!(
            !ids.contains(&&json!(off.id.uuid().to_string())),
            "{}",
            r.text()
        );

        let r = taxii(&h, &vic, &format!("collections/{uuid}/objects/")).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        valid_bundle(&r.json["objects"]);
        let definitions: Vec<Value> = r.json["objects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["type"] == "marking-definition")
            .cloned()
            .collect();
        let served = indicators_of(&r);
        assert_eq!(served.len(), 3, "{}", r.text());
        let marked = |value: &str| {
            served
                .iter()
                .find(|o| o["pattern"].as_str().unwrap().contains(value))
                .unwrap()["object_marking_refs"]
                .clone()
        };
        assert_eq!(marked(ONE), json!([AMBER]));
        assert_eq!(marked("t13d1516h2"), json!([RED]));
        assert_eq!(marked(TWO), json!([WHITE]));
        for (id, level) in [(WHITE, "white"), (AMBER, "amber"), (RED, "red")] {
            // As the STIX 2.1 specification defines them (section 7.2.1.4).
            let definition = json!({
                "type": "marking-definition", "spec_version": "2.1", "id": id,
                "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp",
                "name": format!("TLP:{}", level.to_ascii_uppercase()),
                "definition": {"tlp": level},
            });
            assert!(
                definitions.contains(&definition),
                "{level}: {definitions:?}"
            );
        }
        assert_eq!(definitions.len(), 3, "{definitions:?}");
        let fingerprint = served
            .iter()
            .find(|o| o["pattern"].as_str().unwrap().contains("t13d1516h2"))
            .unwrap()["pattern"]
            .as_str()
            .unwrap()
            .to_owned();
        if old {
            assert!(
                fingerprint.starts_with("[x-rshoney-client-fingerprint:"),
                "{fingerprint}"
            );
        } else {
            assert!(
                fingerprint.starts_with("[x-client-fingerprint:"),
                "{fingerprint}"
            );
            assert!(!r.text().to_lowercase().contains("rshoney"), "{}", r.text());
        }
    }
}

/// A feed that says no marking, holding an entry that says none, still leaves marked: with
/// AMBER, or what `[taxii] default_tlp` says.
#[tokio::test]
async fn what_nobody_marked_leaves_marked() {
    const AMBER: &str = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82";
    const GREEN: &str = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da";
    for (set, marking, label) in [
        (None, AMBER, "tlp:amber"),
        (Some(Tlp::Green), GREEN, "tlp:green"),
    ] {
        let mut feed = Pipeline::feed("Unmarked", "amber");
        feed.tlp = None;
        let pipeline = Arc::new(Pipeline {
            entries: vec![Pipeline::entry(&feed, "address", ONE, None)],
            ..Pipeline::default()
        });
        pipeline.feeds.lock().push(feed.clone());
        let mount = match Arc::try_unwrap(taxii_mount()) {
            Ok(mount) => Arc::new(mount.with_default_tlp(set)),
            Err(_) => unreachable!("a new mount has one owner"),
        };
        let h = Harness::build(relaxed(), move |b| {
            b.with_port::<TaxiiMount>(mount)
                .with_port::<dyn PipelineFeeds>(pipeline)
        })
        .await;
        let vic = h.token("vic", &["viewer"]);
        let r = taxii(
            &h,
            &vic,
            &format!("collections/{}/objects/", feed.id.uuid()),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let served = indicators_of(&r);
        assert_eq!(served.len(), 1, "{}", r.text());
        assert_eq!(served[0]["object_marking_refs"], json!([marking]));
        assert!(
            served[0]["labels"]
                .as_array()
                .is_some_and(|l| l.contains(&json!(label))),
            "{}",
            r.text()
        );
        assert!(
            r.json["objects"]
                .as_array()
                .is_some_and(|o| o.iter().any(|o| o["id"] == marking)),
            "{}",
            r.text()
        );
    }
}
