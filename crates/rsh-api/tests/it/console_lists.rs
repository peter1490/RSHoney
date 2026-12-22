//! The known-scanner and allow lists as the API writes them and the workers read them: one
//! form, or nothing stored.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use http::{Method, StatusCode};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use rsh_alert::console::values;
use rsh_api::backend::StoreBackend;
use rsh_api::modules::detection::live::{
    LiveAlertConfig, LoadedAlertConfig, MemoryLiveAlertConfig,
};
use rsh_api::modules::detection::routing::KnownScanner;
use rsh_api::modules::sessions::actions::AllowList;
use rsh_api::modules::shared::Stored;
use rsh_api::modules::sharing::model::{
    AllowEntry, Candidate, EvidenceRef, Feed, FeedSourceClass, Indicator, IndicatorKind,
};
use rsh_api::modules::sharing::ports::PublicationEngine;
use rsh_api::store::Repository;
use rsh_base::TestEnv;
use rsh_core::Timestamp;
use rsh_core::ids::Id;
use rsh_publish::indicator::IndicatorValue;
use rsh_publish::net::Cidr;
use rsh_publish::{AllowMatcher, FeedCompiler};
use rsh_store::actor_state::MemoryCasActorStateStore;
use rsh_store::state::model::{Setting, kind};
use rsh_store::state::{StateStoreExt, api_collection_range};
use rsh_workers::console::{ConsoleFeed, ConsoleSettings, Holds, Lists};
use rsh_workers::stages::publish::{Screen, Verdict};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::common::{Harness, START, relaxed};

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
    let upper = "E7D705A3286E19EA42F587B344EE6865";
    for (kind, written) in [
        ("hash", json!({"algorithm": "md5", "value": upper})),
        ("fingerprint", json!({"method": "ja3", "value": upper})),
    ] {
        let mut body = written;
        body["category"] = json!("partner");
        body["kind"] = json!(kind);
        let r = h.post("/api/v1/allow-list", &ann, body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{kind}: {}", r.text());
        assert_eq!(r.json["value"], upper.to_lowercase(), "{kind}");
        c.check("createAllowEntry", &r);
    }
    for (kind, written) in [
        ("domain", "xn--a.example-partner.com"),
        ("domain", "partner.0x1"),
        ("network", "::ffff:192.0.2.0/24"),
        ("network", "::/24"),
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

/// The address every record of the table was written to protect, and one none of them lists.
const PROTECTED: &str = "198.18.61.7";
const UNLISTED: &str = "198.18.99.1";

/// What the API and the workers must make of a stored record.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Read {
    /// As the API writes it, or an older form that says the same: nothing else waits.
    Clean,
    /// Both readings of a mapped value are listed; it is reported.
    TwoWays,
    /// What it covers is not known to the workers, or to the API: every address waits.
    Unknown,
}

/// A record as it may be stored: what was written by this API, by an earlier one, or by hand.
struct Row {
    collection: &'static str,
    /// Members laid over a record the API wrote (`allow_entry`), or over its `spec`
    /// (`known_scanner`); `null` takes a member away.
    over: Value,
    read: Read,
}

fn allow(kind: &str, value: Value, read: Read) -> Row {
    Row {
        collection: "allow_entry",
        over: json!({"kind": kind, "value": value}),
        read,
    }
}

fn scanner(over: Value, read: Read) -> Row {
    Row {
        collection: "known_scanner",
        over,
        read,
    }
}

fn table() -> Vec<Row> {
    use Read::{Clean, TwoWays, Unknown};
    let network = |value: &str, read| allow("network", json!(value), read);
    let domain = |value: &str| allow("domain", json!(value), Unknown);
    let listing = |networks: Value, read| scanner(json!({"networks": networks}), read);
    let mut rows = vec![
        // Allow entries of a network.
        network("198.18.61.0/24", Clean),
        network(" 198.18.61.0/24 ", Clean),
        network("198.18.61.0/024", Clean),
        network(PROTECTED, Clean),
        network("::ffff:198.18.61.0/120", Clean),
        network("::ffff:198.18.61.0/24", TwoWays),
        network("::/24", Unknown),
        network("198.18.61.0 /24", Unknown),
        network("198.18.61.0/33", Unknown),
        network("198.18.61.7 (partner)", Unknown),
        network("", Unknown),
        network(&format!("198.18.61.0/24{}", " ".repeat(3000)), Unknown),
        // Allow entries of a name that hold an address.
        domain(PROTECTED),
        domain("198.18.61.7."),
        domain("198.18.61.0/24"),
        domain("::ffff:198.18.61.7"),
        // Entries that do not say what they are.
        allow("planet", json!(PROTECTED), Unknown),
        allow("network", Value::Null, Unknown),
        allow("network", json!(3), Unknown),
        // Known scanners.
        listing(json!(["198.18.61.0/24"]), Clean),
        listing(json!([" 198.18.61.0/24"]), Clean),
        listing(json!(["::ffff:198.18.61.0/24"]), TwoWays),
        listing(json!(["::/24"]), Unknown),
        listing(json!(["198.18.61.0/33"]), Unknown),
        listing(json!(["203.0.114.0/24", "the survey range"]), Unknown),
        listing(json!([]), Unknown),
        listing(json!("198.18.61.0/24"), Unknown),
        scanner(
            json!({"networks": null, "network": ["198.18.61.0/24"]}),
            Unknown,
        ),
        scanner(json!({"networks": null}), Unknown),
        scanner(
            json!({"name": null, "networks": ["198.18.61.0/24"]}),
            Unknown,
        ),
        scanner(
            json!({"expires_at": "never", "networks": ["198.18.61.0/24"]}),
            Unknown,
        ),
    ];
    // A category this API does not know.
    rows.push(Row {
        collection: "allow_entry",
        over: json!({"category": "friend", "kind": "network", "value": "198.18.61.0/24"}),
        read: Unknown,
    });
    rows
}

fn lay(base: &Value, over: &Value) -> Value {
    let mut out = base.clone();
    let members = out.as_object_mut().expect("object");
    for (k, v) in over.as_object().expect("object") {
        if v.is_null() {
            members.remove(k);
        } else {
            members.insert(k.clone(), v.clone());
        }
    }
    out
}

/// The application and the publisher's feed over one state store, and what is asked of them.
struct Guards {
    h: Harness,
    backend: Arc<StoreBackend>,
    feed: Feed,
    compiler: Arc<FeedCompiler>,
}

impl Guards {
    fn row_id(collection: &str) -> Id<kind::Setting> {
        let base = api_collection_range(collection).0.as_u128();
        Id::from_uuid(Uuid::from_u128(base + 1)).expect("uuid v7")
    }

    async fn store(&self, collection: &str, value: Value) {
        let row = Setting {
            id: Self::row_id(collection),
            key: format!("api/{collection}/old"),
            value,
        };
        self.backend
            .shared()
            .state()
            .create("system:test", &row)
            .await
            .expect("stored");
    }

    async fn remove(&self, collection: &str) {
        let id = Self::row_id(collection);
        let row = self
            .backend
            .shared()
            .state()
            .get::<Setting>(id)
            .await
            .expect("read");
        let revision = row.expect("stored").meta.revision;
        self.backend
            .shared()
            .state()
            .delete::<Setting>("system:test", id, revision)
            .await
            .expect("deleted");
    }

    /// Whether the workers, the API's feed guard and its block refusal let `ip` through, and
    /// whether the workers report something they could not read.
    async fn let_through(&self, ip: &str) -> ([bool; 3], bool) {
        let env: Arc<dyn rsh_base::Env> = self.h.env.clone();
        let console = ConsoleFeed::new(
            self.backend.shared().state().clone(),
            Arc::new(MemoryCasActorStateStore::new(env.clone())),
            env.clone(),
            ConsoleSettings::default(),
        );
        console.refresh().await.expect("read");
        let reported = console.current().0.lists_problem.is_some();
        let screen = Screen::new(
            Some(console),
            BTreeMap::from([("feed".to_owned(), self.compiler.clone())]),
            env,
        );
        let address: IpAddr = ip.parse().expect("address");
        let workers =
            screen.verdict("feed", &IndicatorValue::Address { value: address }) == Verdict::Clear;

        let now = Timestamp::now(self.h.env.as_ref());
        let ago = |secs| now.checked_sub(Duration::from_secs(secs)).expect("time");
        let candidate = Candidate {
            indicator: Indicator {
                kind: IndicatorKind::Address,
                value: ip.to_owned(),
                algorithm: None,
                method: None,
            },
            confidence: 100,
            first_seen: ago(3600),
            last_seen: ago(60),
            expires: now.checked_add(Duration::from_secs(3600)),
            source_class: FeedSourceClass::Unknown,
            tags: Default::default(),
            evidence: vec![EvidenceRef {
                session_id: "ses_1".to_owned(),
                observed_at: ago(60),
                stage: None,
                honey_credential: true,
                vulns: Vec::new(),
            }],
        };
        let engine = self.h.app.port::<dyn PublicationEngine>().expect("engine");
        let guard = engine
            .preview(&self.feed, std::slice::from_ref(&candidate), now)
            .await
            .is_ok_and(|r| !r.accepted.is_empty());

        let listed = self.h.app.port::<dyn AllowList>().expect("allow list");
        let block = matches!(listed.lookup(address, now).await, Ok(None));
        ([workers, guard, block], reported)
    }
}

/// Whatever is stored, neither the workers' verdict, the API's feed guard nor its block
/// refusal lets through an address the record was written to protect.
#[tokio::test]
async fn no_stored_record_lets_what_it_protects_through() {
    let env = Arc::new(TestEnv::new(START, 7));
    let backend = Arc::new(StoreBackend::memory(env));
    let h = Harness::build_on(backend.clone(), relaxed(), |b| b).await;
    let (ann, det) = (h.token("ann", &["analyst"]), h.token("det", &["detection"]));

    // A blocking feed, and one record of each list as the API writes it.
    let feed = json!({"name": "block", "purpose": "blocking",
                      "kinds": ["address"], "format": "plain"});
    let made = h.post("/api/v1/feeds", &ann, feed).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let feeds = h.app.port::<dyn Repository<Feed>>().expect("feeds");
    let feed = feeds.scan(1).await.expect("read").remove(0).1.value;
    let entry = json!({"category": "partner", "kind": "network", "value": "192.0.2.0/24"});
    let made = h.post("/api/v1/allow-list", &ann, entry).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let listed = json!({"name": "survey", "reason": "research", "networks": ["192.0.2.0/24"]});
    let made = h
        .post("/api/v1/detection/known-scanners", &det, listed)
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let allows = h.app.port::<dyn Repository<AllowEntry>>().expect("allow");
    let scanners = h
        .app
        .port::<dyn Repository<Stored<KnownScanner>>>()
        .expect("scanners");
    let (key, made) = allows.scan(1).await.expect("read").remove(0);
    let allow_base = serde_json::to_value(&made.value).expect("entry");
    allows.delete(&key, made.revision).await.expect("removed");
    let (key, made) = scanners.scan(1).await.expect("read").remove(0);
    let scanner_base = serde_json::to_value(&made.value).expect("scanner");
    scanners.delete(&key, made.revision).await.expect("removed");

    let compiler = serde_json::from_value(json!({
        "feed_id": "feed", "name": "feed", "purpose": "blocking",
        "kinds": ["address"], "max_ttl_secs": 3600
    }))
    .expect("policy");
    let guards = Guards {
        h,
        backend,
        feed,
        compiler: Arc::new(FeedCompiler::new(compiler).expect("compiler")),
    };
    // Without a record, all three let both addresses through: what follows says something.
    for ip in [PROTECTED, UNLISTED] {
        assert_eq!(guards.let_through(ip).await, ([true; 3], false), "{ip}");
    }

    let mut wrong = Vec::new();
    for row in table() {
        let record = match row.collection {
            "allow_entry" => lay(&allow_base, &row.over),
            _ => {
                let mut record = scanner_base.clone();
                record["spec"] = lay(&scanner_base["spec"], &row.over);
                record
            }
        };
        let what = format!("{}: {}", row.collection, row.over)
            .chars()
            .take(100)
            .collect::<String>();
        guards.store(row.collection, record).await;
        let (through, reported) = guards.let_through(PROTECTED).await;
        if through != [false; 3] {
            wrong.push(format!("{what}: {PROTECTED} let through {through:?}"));
        }
        let (others, _) = guards.let_through(UNLISTED).await;
        if row.read != Read::Unknown && others != [true; 3] {
            wrong.push(format!("{what}: {UNLISTED} held back {others:?}"));
        }
        // A category only this API does not know is read by the workers as the operator's.
        let read_by_the_workers = row.read == Read::Clean || row.over.get("category").is_some();
        if reported == read_by_the_workers {
            wrong.push(format!("{what}: reported {reported}"));
        }
        guards.remove(row.collection).await;
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
