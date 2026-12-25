//! Pins for notification: personal, always expiring, validated targets, entity tags on change,
//! lists with paging and filters, and delivery of matching live events to the notifier port.
//! Every call goes through the application and is checked against the published contract.

use super::common;
#[path = "../fixtures/mod-ops/support.rs"]
mod support;

use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use rsh_api::modules::live::pins::{MemoryPinNotifier, PinNotifier, notify_pins};
use rsh_api::modules::live::{LiveEvent, LiveKind};
use rsh_api::modules::sessions::model::SessionStore;
use rsh_core::{ActorId, SessionId};
use serde_json::json;
use support::{Spec, World, enc, ids};

const PINS: &str = "/api/v1/live/pins";

async fn world() -> (World, Arc<MemoryPinNotifier>) {
    let n = Arc::new(MemoryPinNotifier::default());
    let n2 = n.clone();
    (
        World::new(move |b| b.with_port::<dyn PinNotifier>(n2)).await,
        n,
    )
}

#[tokio::test]
async fn pins_are_personal_validated_and_versioned() {
    let (w, _) = world().await;
    let c = w.h.contract();
    let vic = w.h.token("vic", &["viewer"]);
    let aud = w.h.token("aud", &["auditor"]);
    let sid = w.session(Spec::http("45.33.32.156", "/x"));

    // Anyone who reads sessions may pin; nobody unauthenticated.
    let body = json!({"target": "session", "target_id": sid, "note": "VPN exploit follow-up"});
    let r = w.h.call(Method::POST, PINS, None, Some(body.clone())).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    c.check("pinForNotification", &r);
    let r = w.h.post(PINS, &vic, body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
    c.check("pinForNotification", &r);
    let id = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(
        r.json["spec"]["expires_at"], "2026-01-31T00:00:00Z",
        "30 days by default"
    );
    let etag = r.etag();
    assert_eq!(w.audited("pinForNotification").len(), 1);

    // Another person neither sees nor changes it.
    let item = format!("{PINS}/{id}");
    let r = w.h.get(&item, &aud).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("getPin", &r);
    let r =
        w.h.call_with(
            Method::DELETE,
            &item,
            Some(&aud),
            None,
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    c.check("deletePin", &r);
    let r = w.h.get(PINS, &aud).await;
    assert!(ids(&r).is_empty());

    // Validation.
    for bad in [
        json!({"target": "actor", "target_id": sid}),
        json!({"target": "session", "target_id": "ses_nope"}),
        json!({"target": "session", "target_id": sid, "expires_at": "2026-06-01T00:00:00Z"}),
        json!({"target": "session", "target_id": sid, "expires_at": "2025-06-01T00:00:00Z"}),
        json!({"target": "session", "target_id": sid, "note": "x".repeat(501)}),
        json!({"target": "session", "target_id": sid, "note": "a\u{0}b"}),
    ] {
        let r = w.h.post(PINS, &vic, bad.clone()).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {}",
            r.text()
        );
        c.check("pinForNotification", &r);
    }
    let r =
        w.h.post(PINS, &vic, json!({"target": "decoy", "target_id": sid}))
            .await;
    assert_eq!(r.status.as_u16() / 100, 4);
    c.check("pinForNotification", &r);

    // Change with If-Match only.
    let mut spec = json!({"id": id, "target": "session", "target_id": sid, "note": "changed"});
    let r =
        w.h.call_with(
            Method::PUT,
            &item,
            Some(&vic),
            Some(spec.clone()),
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a replacement states its expiry"
    );
    c.check("replacePin", &r);
    spec["expires_at"] = json!("2026-02-15T00:00:00Z");
    let r =
        w.h.call(Method::PUT, &item, Some(&vic), Some(spec.clone()))
            .await;
    assert_eq!(r.code(), "precondition_required");
    c.check("replacePin", &r);
    let r =
        w.h.call_with(
            Method::PUT,
            &item,
            Some(&vic),
            Some(spec.clone()),
            &[("if-match", "\"old\"")],
        )
        .await;
    assert_eq!(r.code(), "precondition_failed");
    c.check("replacePin", &r);
    let r =
        w.h.call_with(
            Method::PUT,
            &item,
            Some(&vic),
            Some(spec),
            &[("if-match", &etag)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    c.check("replacePin", &r);
    assert_eq!(r.json["spec"]["note"], "changed");
    let r =
        w.h.call_with(
            Method::DELETE,
            &item,
            Some(&vic),
            None,
            &[("if-match", &r.etag())],
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    c.check("deletePin", &r);
    assert_eq!(
        w.audit()
            .iter()
            .filter(|a| a["object"]["kind"] == "pin" && a["outcome"] == "success")
            .count(),
        3
    );
}

#[tokio::test]
async fn pin_lists_page_filter_and_sort() {
    let (w, _) = world().await;
    let c = w.h.contract();
    let vic = w.h.token("vic", &["viewer"]);
    let env = rsh_base::TestEnv::new(common::START, 3);
    for i in 0..3 {
        let sid = w.session(Spec::http("45.33.32.156", &format!("/{i}")));
        let r =
            w.h.post(PINS, &vic, json!({"target": "session", "target_id": sid}))
                .await;
        assert_eq!(r.status, StatusCode::CREATED);
        w.h.env.advance(Duration::from_secs(1));
    }
    let actor = ActorId::generate(&env);
    let r =
        w.h.post(PINS, &vic, json!({"target": "actor", "target_id": actor}))
            .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());

    let r = w.h.get(&format!("{PINS}?limit=3"), &vic).await;
    assert_eq!(r.status, StatusCode::OK);
    c.check("listPins", &r);
    assert_eq!(ids(&r).len(), 3);
    let cursor = r.json["next_cursor"].as_str().unwrap().to_owned();
    let r =
        w.h.get(&format!("{PINS}?limit=3&cursor={}", enc(&cursor)), &vic)
            .await;
    assert_eq!(ids(&r).len(), 1);
    let r =
        w.h.get(&format!("{PINS}?q={}", enc("target:actor")), &vic)
            .await;
    c.check("listPins", &r);
    assert_eq!(r.json["items"][0]["spec"]["target_id"], actor.to_string());
    let r =
        w.h.get(&format!("{PINS}?sort=created_at&limit=1"), &vic)
            .await;
    let first = r.json["items"][0]["spec"]["target"].clone();
    assert_eq!(first, "session");
    let r = w.h.get(&format!("{PINS}?sort=nosuch"), &vic).await;
    assert_eq!(r.code(), "invalid_sort");
    c.check("listPins", &r);
}

#[tokio::test]
async fn live_events_reach_the_owners_of_matching_live_pins() {
    let (w, notifier) = world().await;
    let vic = w.h.token("vic", &["viewer"]);
    let ana = w.h.token("ana", &["analyst"]);
    let env = rsh_base::TestEnv::new(common::START, 9);
    let actor = ActorId::generate(&env);
    let sid = w.session_with(Spec::http("45.33.32.156", "/x"), |d| {
        d["rshoney"]["actor"] = json!({"id": actor});
    });
    let other = w.session(Spec::http("45.33.32.157", "/y"));
    let r =
        w.h.post(PINS, &vic, json!({"target": "session", "target_id": sid}))
            .await;
    assert_eq!(r.status, StatusCode::CREATED);
    // Pins are read in identifier order, which follows the time they were made: without a
    // step between them it follows the random part.
    w.h.env.advance(Duration::from_millis(1));
    let r =
        w.h.post(
            PINS,
            &ana,
            json!({"target": "actor", "target_id": actor, "expires_at": "2026-01-02T00:00:00Z"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());

    let event = |id: SessionId| {
        let rec = w.store.clone();
        async move {
            let (r, _) = rec.get(id, 1).await.unwrap().unwrap();
            LiveEvent {
                kind: LiveKind::SessionUpdated,
                at: r.summary.started_at,
                session: r.summary,
            }
        }
    };
    let state = w.h.app.state();
    assert_eq!(notify_pins(state, &event(sid).await).await, 2);
    assert_eq!(notify_pins(state, &event(other).await).await, 0);
    let sent = notifier.sent.lock().clone();
    let owners: Vec<&str> = sent.iter().map(|n| n.owner.as_str()).collect();
    assert_eq!(owners, ["user:vic", "user:ana"]);
    // Notifications carry identifiers and addresses, never attacker text.
    let text = serde_json::to_string(&sent).unwrap();
    assert!(!text.contains("/x"));

    // Expired pins stay silent.
    w.h.env.advance(Duration::from_secs(2 * 86_400));
    assert_eq!(notify_pins(state, &event(sid).await).await, 1);
}
