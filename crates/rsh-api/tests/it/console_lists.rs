//! The known-scanner and allow lists as the API writes them and the workers read them: one
//! form, or nothing stored.

use std::collections::BTreeMap;
use std::sync::Arc;

use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_alert::console::values;
use rsh_api::modules::detection::live::{
    LiveAlertConfig, LoadedAlertConfig, MemoryLiveAlertConfig,
};
use rsh_api::modules::detection::routing::KnownScanner;
use rsh_api::modules::shared::Stored;
use rsh_api::modules::sharing::model::AllowEntry;
use rsh_api::store::Repository;
use rsh_core::Timestamp;
use rsh_publish::AllowMatcher;
use rsh_publish::net::Cidr;
use rsh_workers::console::{Holds, Lists};
use serde_json::{Value, json};

use crate::common::{Harness, relaxed};

/// Values near what the lists take: networks and names with the slips a person makes, and
/// anything at all.
fn value() -> impl Strategy<Value = String> {
    let space = || prop_oneof![5 => Just(""), 1 => Just(" "), 1 => Just("\t"), 1 => Just("\r\n")];
    let network = (
        space(),
        prop_oneof![
            "(192\\.0\\.2|198\\.51\\.100)\\.[0-9]{1,3}",
            "::ffff:192\\.0\\.2\\.[0-9]{1,3}",
            "::ffff:c000:2[0-9a-f]{2}",
            "2001:db8:[0-9a-fA-F]{0,4}::[0-9a-f]{0,4}",
        ],
        prop_oneof![
            "",
            "/[0-9]{1,3}",
            "/0[0-9]{1,2}",
            "/(16|24|32|48|64|96|120|128)",
            " /24",
            "/+24",
            "/",
        ],
        space(),
    )
        .prop_map(|(a, b, c, d)| format!("{a}{b}{c}{d}"));
    let name = (
        space(),
        prop_oneof![
            "[a-zA-Z]{1,8}(\\.[a-z]{2,6}){1,2}",
            "[a-z0-9_-]{1,12}(\\.[a-zA-Z0-9_-]{1,12}){0,3}",
            "xn--[a-z0-9-]{0,10}(\\.[a-z]{2,6}){0,2}",
            "[a-z]{1,8}\\.(0x[0-9a-f]{1,3}|[0-9]{1,4}|0[0-7]{1,3})",
            "(bücher|straße)\\.[a-z]{2,3}",
        ],
        prop_oneof![5 => Just(""), 1 => Just("."), 1 => Just(".."), 1 => Just(" ")],
    )
        .prop_map(|(a, b, c)| format!("{a}{b}{c}"));
    prop_oneof![3 => network, 3 => name, 1 => "\\PC{0,60}"]
}

/// What the workers read of a stored allow entry.
fn allowed(stored: &Value) -> Lists {
    let mut lists = Lists::default();
    lists
        .add_allow(stored)
        .unwrap_or_else(|e| panic!("the workers cannot read {stored}: {e}"));
    assert_eq!(lists.holds, Holds::default(), "{stored}");
    lists
}

/// The networks or the name the workers matched of an allow entry.
fn matched(lists: &Lists) -> Vec<String> {
    lists
        .allow
        .iter()
        .map(|a| match &a.entry.matcher {
            AllowMatcher::Network { value } => value.to_string(),
            AllowMatcher::Domain { value } => value.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn whatever_the_api_takes_the_workers_read_the_same() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let h = rt.block_on(Harness::with_config(relaxed()));
    let (ann, det) = (h.token("ann", &["analyst"]), h.token("det", &["detection"]));
    let mut runner = TestRunner::new(Config {
        cases: 512,
        failure_persistence: None,
        ..Config::default()
    });
    let taken = [const { std::sync::atomic::AtomicU32::new(0) }; 3];
    let count = |i: usize| taken[i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let result = runner.run(&value(), |written| {
        rt.block_on(async {
            for (i, kind) in ["network", "domain"].into_iter().enumerate() {
                let body = json!({"category": "partner", "kind": kind, "value": written});
                let r = h.post("/api/v1/allow-list", &ann, body).await;
                if r.status != StatusCode::CREATED {
                    prop_assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
                    continue;
                }
                count(i);
                let stored = r.json["value"].as_str().expect("value").to_owned();
                // The stored value is the one form of what was written.
                let form = match kind {
                    "network" => values::network(&written).ok().map(|n| n.to_string()),
                    _ => values::name(&written),
                };
                prop_assert_eq!(Some(&stored), form.as_ref());
                let expected = match kind {
                    "network" => Cidr::parse(&stored).expect("a network").to_string(),
                    _ => stored.clone(),
                };
                prop_assert_eq!(matched(&allowed(&r.json)), vec![expected]);
            }
            let body = json!({"name": "survey", "reason": "research", "networks": [written]});
            let r = h.post("/api/v1/detection/known-scanners", &det, body).await;
            if r.status != StatusCode::CREATED {
                prop_assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
                return Ok(());
            }
            count(2);
            let spec = &r.json["spec"];
            let stored = spec["networks"][0].as_str().expect("network").to_owned();
            let form = values::network(&written).ok().map(|n| n.to_string());
            prop_assert_eq!(Some(&stored), form.as_ref());
            let mut lists = Lists::default();
            prop_assert_eq!(lists.add_scanner(spec), Ok(()), "{}", spec);
            prop_assert_eq!(&lists.holds, &Holds::default());
            prop_assert_eq!(
                lists.scanners[0].networks.clone(),
                vec![Cidr::parse(&stored).expect("a network")]
            );
            Ok(())
        })
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    // The strategy reaches what it is for.
    for (i, n) in taken.iter().enumerate() {
        assert!(n.load(std::sync::atomic::Ordering::Relaxed) > 20, "{i}");
    }
}

#[tokio::test]
async fn the_lists_are_stored_in_their_one_form_or_refused() {
    let h = Harness::with_config(relaxed()).await;
    let (ann, det) = (h.token("ann", &["analyst"]), h.token("det", &["detection"]));
    let c = h.contract();
    let scanner = |n: &str| json!({"name": "survey", "reason": "research", "networks": [n]});
    for (written, stored) in [
        ("192.0.2.0/24 ", "192.0.2.0/24"),
        (" 198.51.100.7", "198.51.100.7/32"),
        ("192.0.2.0/024", "192.0.2.0/24"),
        ("::ffff:192.0.2.0/120", "192.0.2.0/24"),
    ] {
        let r = h
            .post("/api/v1/detection/known-scanners", &det, scanner(written))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text());
        assert_eq!(r.json["spec"]["networks"], json!([stored]), "{written:?}");
        c.check("addKnownScanner", &r);
    }
    for (kind, written) in [
        ("domain", "xn--a.example-partner.com"),
        ("domain", "partner.0x1"),
        ("network", "::ffff:192.0.2.0/24"),
    ] {
        let body = json!({"category": "partner", "kind": kind, "value": written});
        let r = h.post("/api/v1/allow-list", &ann, body).await;
        assert_eq!(
            r.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{written}: {}",
            r.text()
        );
        c.check("createAllowEntry", &r);
    }
    let r = h
        .post(
            "/api/v1/detection/known-scanners",
            &det,
            scanner("::ffff:192.0.2.0/24"),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text());
    c.check("addKnownScanner", &r);
}

/// Fills the repository to one short of the limit with copies of its first value.
async fn fill<V: Clone + Send + Sync + 'static>(h: &Harness, first: &str) {
    let repo = h.app.port::<dyn Repository<V>>().expect("repository");
    let value = repo.get(first).await.expect("read").expect("stored").value;
    for n in 2..values::MAX_LIST_ENTRIES {
        repo.insert(&format!("copy_{n:05}"), value.clone())
            .await
            .expect("insert");
    }
}

#[tokio::test]
async fn a_list_takes_no_more_than_the_workers_read() {
    let h = Harness::with_config(relaxed()).await;
    let (ann, det) = (h.token("ann", &["analyst"]), h.token("det", &["detection"]));
    let c = h.contract();
    let entry = json!({"category": "partner", "kind": "network", "value": "192.0.2.0/24"});
    let scanner = json!({"name": "survey", "reason": "research", "networks": ["198.51.100.7"]});
    for (path, op, token, body, key) in [
        ("/api/v1/allow-list", "createAllowEntry", &ann, entry, "id"),
        (
            "/api/v1/detection/known-scanners",
            "addKnownScanner",
            &det,
            scanner,
            "id",
        ),
    ] {
        let first = h.post(path, token, body.clone()).await;
        assert_eq!(first.status, StatusCode::CREATED, "{}", first.text());
        let id = first.json[key].as_str().expect("id").to_owned();
        match op {
            "createAllowEntry" => fill::<AllowEntry>(&h, &id).await,
            _ => fill::<Stored<KnownScanner>>(&h, &id).await,
        }
        // The last one that fits, then one too many.
        let last = h.post(path, token, body.clone()).await;
        assert_eq!(last.status, StatusCode::CREATED, "{}", last.text());
        let over = h.post(path, token, body).await;
        assert_eq!(
            over.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            over.text()
        );
        assert_eq!(over.json["code"], "policy_violation", "{}", over.text());
        assert!(over.text().contains("10000"), "{}", over.text());
        c.check(op, &over);
    }
}

#[tokio::test]
async fn what_the_workers_hold_back_is_said_on_the_entries_and_the_feeds() {
    const WHY: &str = "not published to feeds: addresses and networks: allow_entry ale_x";
    let live = Arc::new(MemoryLiveAlertConfig::default());
    let loaded = |lists_refused: Option<&str>| {
        Some(LoadedAlertConfig {
            loaded_at: Timestamp::UNIX_EPOCH,
            rules: BTreeMap::new(),
            channels: BTreeMap::new(),
            refused: None,
            lists_refused: lists_refused.map(str::to_owned),
        })
    };
    let port = live.clone();
    let h = Harness::build(relaxed(), move |b| b.with_port::<dyn LiveAlertConfig>(port)).await;
    let ann = h.token("ann", &["analyst"]);
    let c = h.contract();

    for why in [Some(WHY), None] {
        live.report(loaded(why));
        let want = why.map_or(Value::Null, |w| json!(w));
        let entry = json!({"category": "partner", "kind": "network", "value": "192.0.2.0/24"});
        let made = h.post("/api/v1/allow-list", &ann, entry).await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
        assert_eq!(made.json["refused"], want, "{}", made.text());
        c.check("createAllowEntry", &made);
        let listed = h.get("/api/v1/allow-list", &ann).await;
        assert_eq!(
            listed.json["items"][0]["refused"],
            want,
            "{}",
            listed.text()
        );
        c.check("listAllowEntries", &listed);
        let one = format!(
            "/api/v1/allow-list/{}",
            made.json["id"].as_str().expect("id")
        );
        let patched = h
            .call_with(
                Method::PATCH,
                &one,
                Some(&ann),
                Some(json!({"note": "partner egress"})),
                &[("if-match", made.json["etag"].as_str().expect("etag"))],
            )
            .await;
        assert_eq!(patched.status, StatusCode::OK, "{}", patched.text());
        assert_eq!(patched.json["refused"], want, "{}", patched.text());
        c.check("updateAllowEntry", &patched);

        let name = if why.is_some() { "held" } else { "free" };
        let feed = json!({"name": name, "purpose": "blocking",
                          "kinds": ["address"], "format": "plain"});
        let made = h.post("/api/v1/feeds", &ann, feed).await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
        assert_eq!(made.json["refused"], want, "{}", made.text());
        c.check("createFeed", &made);
        let one = format!("/api/v1/feeds/{}", made.json["id"].as_str().expect("id"));
        let got = h.get(&one, &ann).await;
        assert_eq!(got.json["refused"], want, "{}", got.text());
        c.check("getFeed", &got);
        let listed = h.get("/api/v1/feeds", &ann).await;
        for item in listed.json["items"].as_array().expect("items") {
            assert_eq!(item["refused"], want, "{}", listed.text());
        }
        c.check("listFeeds", &listed);
    }
}
