//! Behaviour of the Replica runtime over the illustrative fixture.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_base::{BoxFuture, CapturedSecret, ConnInfo, Env, TestEnv};
use rsh_profile::spec::StageSpec;
use rsh_profile::{
    ConnectionDisposition, DecoyConfig, HttpRequestView, InstantiateError, MatchTier,
    MemoryStateStore, MissReason, Outcome, RequestContext, ResponseSource, Runtime, RuntimeDeps,
    StateError, StateKey, StateStore, TextRequest,
};

const PACK: &str = "illustrative-traversal";

fn miss(o: &Outcome) -> &rsh_profile::Miss {
    match o {
        Outcome::Miss(m) => m,
        Outcome::Answer(p) => panic!("expected a miss, got {}", p.annotations.route_id),
    }
}

fn body(p: &rsh_profile::ResponsePlan) -> String {
    text(&p.http().expect("http message").body)
}

fn header(p: &rsh_profile::ResponsePlan, name: &str) -> String {
    text(
        p.http()
            .expect("http")
            .header(name.as_bytes())
            .unwrap_or_default(),
    )
}

// --- Matching ----------------------------------------------------------------------------------

#[tokio::test]
async fn layers_are_selected_outermost_first() {
    let h = Harness::new(&[]);
    let p = h.answer(&get("/login.html").with_anomaly("bare-lf")).await;
    assert_eq!(p.annotations.layer, "kernel");
    assert_eq!(p.annotations.route_id, "kernel-bad-request");
    assert_eq!(p.annotations.source, ResponseSource::Class);
    assert_eq!(p.connection, ConnectionDisposition::Close);

    let p = h
        .answer(&rsh_profile::HttpRequestView::new("TRACE", "/"))
        .await;
    assert_eq!(p.annotations.route_id, "kernel-bad-request");

    // Higher priority class rule wins; silent answer with a reset.
    let p = h
        .answer(&rsh_profile::HttpRequestView::new("TRACK", "/"))
        .await;
    assert_eq!(p.annotations.route_id, "kernel-drop-track");
    assert!(p.message.is_none());
    assert!(p.wire_bytes().is_empty());
    assert_eq!(p.connection, ConnectionDisposition::Reset);
    assert_eq!(p.annotations.signature.as_deref(), Some("sig.track-probe"));

    let p = h.answer(&get("/login.html")).await;
    assert_eq!(p.annotations.layer, "webserver");
    let p = h.answer(&get("/api/status")).await;
    assert_eq!(p.annotations.layer, "framework");
}

#[tokio::test]
async fn exact_routes_compare_raw_bytes() {
    let h = Harness::new(&[]);
    assert_eq!(
        h.answer(&get("/login.html")).await.annotations.tier,
        MatchTier::Exact
    );
    for t in [
        "/login.html?",
        "/LOGIN.html",
        "/login.html/",
        "http://gw/login.html",
        "//login.html",
    ] {
        let o = h.send(&get(t)).await;
        let m = miss(&o);
        assert_eq!(
            m.reason,
            MissReason::UnvalidatedClass {
                rule: "not-found".into()
            },
            "{t}"
        );
        let d = m.degraded.as_ref().expect("degraded answer");
        assert_eq!(d.annotations.source, ResponseSource::Degraded);
        assert_eq!(d.annotations.route_id, "not-found");
    }
}

#[tokio::test]
async fn parametric_routes_bind_parameters() {
    let h = Harness::new(&[]);
    let p = h.answer(&get("/api/users/42")).await;
    assert_eq!(p.annotations.tier, MatchTier::Parametric);
    assert_eq!(p.annotations.source, ResponseSource::Exact);
    assert_eq!(
        p.annotations.params,
        vec![("id".to_owned(), "42".to_owned())]
    );
    assert_eq!(body(&p), r#"{"id":42,"tag":"7631BC07"}"#);

    // Normalisation before matching: %2D is an unreserved `-`, `//` merges.
    let p = h.answer(&get("/static//app%2Dmain.js")).await;
    assert_eq!(p.annotations.route_id, "static-script");
    assert_eq!(
        p.annotations.params,
        vec![("name".to_owned(), "app-main".to_owned())]
    );

    // The `when` guard rejects a non-numeric id: near miss, degraded framework answer.
    let o = h.send(&get("/api/users/abc")).await;
    let m = miss(&o);
    assert_eq!(m.near, vec!["api-user".to_owned()]);
    assert_eq!(m.layer.as_deref(), Some("framework"));
    assert_eq!(
        m.degraded.as_ref().map(|d| d.annotations.route_id.as_str()),
        Some("api-error")
    );

    // Query matcher of a parametric route.
    assert!(h.send(&get("/api/search?x=1")).await.is_miss());
    assert_eq!(
        h.answer(&get("/api/search?q=1")).await.annotations.route_id,
        "api-search"
    );
}

#[tokio::test]
async fn validated_class_rules_answer_and_normalise() {
    let h = Harness::new(&[]);
    for t in ["/a/../etc/passwd", "/a/%2e%2e/etc/passwd", "/x/%2E%2E/y"] {
        let p = h.answer(&get(t)).await;
        assert_eq!(p.annotations.route_id, "dot-dot", "{t}");
        assert_eq!(p.annotations.tier, MatchTier::Class);
        assert_eq!(p.annotations.source, ResponseSource::Class);
    }
}

#[tokio::test]
async fn misses_carry_reason_and_reflect_safely() {
    let h = Harness::new(&[]);
    let o = h.send(&get("/<script>")).await;
    let m = miss(&o);
    let d = m.degraded.as_ref().expect("degraded");
    assert_eq!(
        body(d),
        "<html><body>Not found: /&lt;script&gt;</body></html>\n"
    );
    assert_eq!(header(d, "Content-Length"), body(d).len().to_string());
}

#[tokio::test]
async fn no_layer_miss() {
    // Restrict the framework to /api/v2/: /api/status is then claimed by no layer.
    let profile = replace_in(
        "profile.yaml",
        "  - id: framework\n    description: Application framework behind the web server.\n",
        "  - id: framework\n    description: Application framework behind the web server.\n    answers_when: { path: { prefix: /api/v2/ } }\n",
    );
    let bundle = load_edited(&[("profile.yaml", Some(&profile))]);
    let h = Harness::build(bundle, &[], 1);
    let o = h.send(&get("/api/status")).await;
    let m = miss(&o);
    assert_eq!(m.reason, MissReason::NoLayer);
    assert_eq!(m.layer, None);
    // The profile-wide fallback still provides a degraded answer.
    assert_eq!(
        m.degraded.as_ref().map(|d| d.annotations.route_id.as_str()),
        Some("not-found")
    );
}

// --- Responses ---------------------------------------------------------------------------------

#[tokio::test]
async fn content_length_matches_body_and_head_omits_it() {
    let h = Harness::new(&[]);
    for t in [
        "/login.html",
        "/help.html",
        "/favicon.ico",
        "/static/a.js",
        "/api/users/7",
    ] {
        let p = h.answer(&get(t)).await;
        let m = p.http().expect("http");
        assert_eq!(
            header(&p, "Content-Length"),
            m.body.len().to_string(),
            "{t}"
        );
        assert!(p.wire_bytes().ends_with(&m.body), "{t}");
    }
    let get_p = h.answer(&get("/login.html")).await;
    let head = h
        .answer(&rsh_profile::HttpRequestView::new("HEAD", "/login.html"))
        .await;
    assert_eq!(
        header(&head, "Content-Length"),
        header(&get_p, "Content-Length")
    );
    assert!(head.wire_bytes().ends_with(b"\r\n\r\n"));
    assert_eq!(
        head.http().expect("http").body,
        get_p.http().expect("http").body
    );
}

#[tokio::test]
async fn splices_and_interpolation() {
    let h = Harness::new(&[]);
    let p = h.answer(&get("/login.html")).await;
    let b = body(&p);
    assert!(b.contains("<title>Demo Gateway - gw-edge-01</title>"));
    assert!(!b.contains("@@"));
    let csrf = b
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("csrf");
    assert_eq!(csrf.len(), 24, "18 bytes, base64url without padding");
    assert!(
        csrf.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    );

    let p = h.answer(&get("/help.html")).await;
    let b = body(&p);
    assert!(b.contains("Host gw-edge-01, generated Sun, 01 Mar 2026 12:00:00 GMT."));
    assert!(b.contains("Literal dollar: ${not_a_var}"));
    let wire = text(&p.wire_bytes());
    assert!(wire.contains("\r\nX-Powered-By:Demo\r\n"));
    assert!(wire.contains("\r\nX-Request-Id:   "));
}

#[tokio::test]
async fn exact_header_casing_and_order() {
    let h = Harness::new(&[]);
    let p = h.answer(&get("/login.html")).await;
    let names: Vec<String> = p
        .http()
        .expect("http")
        .headers
        .iter()
        .filter_map(|x| x.name().map(text))
        .collect();
    assert_eq!(
        names,
        [
            "Date",
            "Server",
            "content-type",
            "Last-Modified",
            "ETag",
            "Set-Cookie",
            "Content-Length"
        ]
    );
}

#[tokio::test]
async fn lf_line_endings_and_close_delimited() {
    let h = Harness::new(&[]);
    let p = h.answer(&get("/cgi-bin/status")).await;
    let wire = p.wire_bytes();
    assert!(!wire.contains(&b'\r'));
    assert!(wire.starts_with(b"HTTP/1.0 200 OK\nContent-Type: text/plain\n\nstatus=ok\n"));
    assert_eq!(p.connection, ConnectionDisposition::Close);
    let p = h.answer(&get("/server-status")).await;
    assert_eq!(
        p.connection,
        ConnectionDisposition::Hang(Duration::from_millis(1500))
    );
}

#[tokio::test]
async fn reflection_is_encoded_and_bounded() {
    let h = Harness::new(&[]);
    let long = "A".repeat(500);
    let p = h
        .answer(&get("/cgi-bin/status").with_header("user-agent", Bytes::from(format!("<{long}"))))
        .await;
    let b = body(&p);
    // `max_len: 64` before encoding, then HTML-encoded.
    let line = b
        .lines()
        .find(|l| l.starts_with("seen-ua="))
        .expect("ua line");
    assert_eq!(line, format!("seen-ua=&lt;{}", "A".repeat(63)));

    let p = h.answer(&get("/api/search?q=%3Cb%3E%22%2F%C3%A9")).await;
    assert_eq!(
        body(&p),
        r#"{"query":"<b>\"\/\u00e9","attr":"&lt;b>&quot;/é","ua":"-"}"#
    );
    assert_eq!(header(&p, "X-Query-Url"), "%3Cb%3E%22%2F%C3%A9");
}

#[tokio::test]
async fn a_reflection_limited_to_known_shapes_writes_the_fallback_for_others() {
    let route = r#"routes:
  - id: echo-host
    layer: webserver
    match: { exact: { method: GET, target: /echo-host } }
    vars:
      h1:
        reflect:
          part: req.host
          encode: [lower]
          only: '[A-Za-z0-9.-]+'
          otherwise: "srv-${fact.product.ssh_version}.example"
    response:
      status: HTTP/1.1 200 OK
      headers:
        - [Location, "http://${h1}/x/"]
        - [Content-Length, "0"]

"#;
    let edited = replace_in("routes/webserver.yaml", "routes:\n", route);
    let h = Harness::build(
        load_edited(&[("routes/webserver.yaml", Some(&edited))]),
        &[],
        7,
    );
    let location = |host: Option<&str>| {
        let mut req = HttpRequestView::new("GET", Bytes::from_static(b"/echo-host"));
        if let Some(host) = host {
            req = req.with_header("Host", Bytes::copy_from_slice(host.as_bytes()));
        }
        req
    };
    // A captured shape is written back, through the encoders.
    let p = h.answer(&location(Some("Other.Example"))).await;
    assert_eq!(header(&p, "Location"), "http://other.example/x/");
    // A shape the pattern does not allow, and no `Host` at all, get the fallback.
    for host in [Some("other.example:8080"), Some("a b"), None] {
        let p = h.answer(&location(host)).await;
        assert_eq!(
            header(&p, "Location"),
            "http://srv-4.2.example/x/",
            "{host:?}"
        );
    }
    // The pattern is anchored and a bad one is refused at load.
    let bad = edited.replace("'[A-Za-z0-9.-]+'", "'(unclosed'");
    let e = load_error(&[("routes/webserver.yaml", Some(&bad))]);
    assert!(e.mentions("reflect.only"), "{e}");
}

#[tokio::test]
async fn one_range_of_a_body_is_served_where_the_route_says_so() {
    let route = r#"routes:
  - id: part
    layer: webserver
    match: { exact: { method: GET, target: /part } }
    priority: 5
    when:
      byte_range:
        header: Range
        unit: bytes
        length: 10
        asks: [closed, closed_past_end, open, suffix]
    response:
      status: HTTP/1.1 206 Partial Content
      headers:
        - [Content-Range, "bytes ${range.first}-${range.last}/${range.total}"]
        - [Content-Length, "${body.length}"]
      body:
        literal: "0123456789"
        range: { header: Range, unit: bytes }
  - id: whole
    layer: webserver
    match: { exact: { method: GET, target: /part } }
    response:
      status: HTTP/1.1 200 OK
      headers:
        - [Content-Length, "${body.length}"]
      body: { literal: "0123456789" }

"#;
    let edited = replace_in("routes/webserver.yaml", "routes:\n", route);
    let h = Harness::build(
        load_edited(&[("routes/webserver.yaml", Some(&edited))]),
        &[],
        7,
    );
    let ask = |range: &str| {
        HttpRequestView::new("GET", Bytes::from_static(b"/part"))
            .with_header("Range", Bytes::copy_from_slice(range.as_bytes()))
    };
    for (value, first, part) in [
        ("bytes=0-3", 0, "0123"),
        ("bytes=4-99", 4, "456789"),
        ("bytes=7-", 7, "789"),
        ("bytes=-2", 8, "89"),
    ] {
        let p = h.answer(&ask(value)).await;
        assert_eq!(body(&p), part, "{value}");
        assert_eq!(header(&p, "Content-Length"), part.len().to_string());
        assert_eq!(
            header(&p, "Content-Range"),
            format!("bytes {first}-{}/10", first + part.len() - 1)
        );
    }
    // Kinds the route does not list, and values that name no single range, get the whole.
    for value in [
        "bytes=-40",
        "bytes=10-",
        "bytes=9-0",
        "bytes=0-0,2-3",
        "items=0-1",
        "",
    ] {
        let p = h.answer(&ask(value)).await;
        assert_eq!(body(&p), "0123456789", "{value}");
    }
    let bad = edited.replace("unit: bytes\n        length", "unit: ''\n        length");
    let e = load_error(&[("routes/webserver.yaml", Some(&bad))]);
    assert!(e.mentions("byte_range"), "{e}");
}

// --- Variables and state -----------------------------------------------------------------------

#[tokio::test]
async fn value_scopes() {
    let h = Harness::new(&[]);
    let sid = |p: &rsh_profile::ResponsePlan| header(p, "Set-Cookie");
    let a = h.answer(&get("/login.html")).await;
    let b = h.answer(&get("/login.html")).await;
    assert_eq!(sid(&a), sid(&b), "session-scoped value is stable");

    let mut other = ConnInfo::for_test();
    other.session_id = "ses_other".into();
    let c = h.send_as(&get("/login.html"), &other, "actor-1").await;
    let c = c.plan().expect("answer");
    assert_ne!(sid(&a), sid(c), "another session gets another value");

    // Decoy-scoped random value, request-scoped GUID, decoy counter.
    let s1 = h.answer(&get("/api/status")).await;
    let s2 = h.send_as(&get("/api/status"), &other, "actor-9").await;
    let s2 = s2.plan().expect("answer");
    let j1: serde_json::Value = serde_json::from_str(&body(&s1)).expect("json");
    let j2: serde_json::Value = serde_json::from_str(&body(s2)).expect("json");
    assert_eq!(j1["seq"], 1000);
    assert_eq!(j2["seq"], 1001);
    assert_ne!(j1["id"], j2["id"]);
    let cgi1 = body(&h.answer(&get("/cgi-bin/status")).await);
    let cgi2 = body(
        h.send_as(&get("/cgi-bin/status"), &other, "x")
            .await
            .plan()
            .expect("a"),
    );
    let serial = |b: &str| {
        b.lines()
            .find(|l| l.starts_with("serial="))
            .map(str::to_owned)
    };
    assert_eq!(serial(&cgi1), serial(&cgi2));
}

#[tokio::test]
async fn clock_and_derived_times_follow_env() {
    let h = Harness::new(&[]);
    let p = h.answer(&get("/")).await;
    assert_eq!(header(&p, "Date"), "Sun, 01 Mar 2026 12:00:00 GMT");
    h.env.advance(Duration::from_secs(3661));
    let p = h.answer(&get("/")).await;
    assert_eq!(header(&p, "Date"), "Sun, 01 Mar 2026 13:01:01 GMT");
    let p = h.answer(&get("/api/status")).await;
    let j: serde_json::Value = serde_json::from_str(&body(&p)).expect("json");
    // Boot 2026-02-27T08:00:00Z; now 2026-03-01T13:01:01Z.
    assert_eq!(j["uptime_cs"], (2 * 86_400 + 5 * 3600 + 61) * 100);
    assert_eq!(j["at"], "2026-03-01 14:01:01");
    let p = h.answer(&get("/login.html")).await;
    assert_eq!(header(&p, "Last-Modified"), "Thu, 01 Jan 2026 00:00:00 GMT");
}

#[tokio::test]
async fn login_lockout_and_expiry() {
    let h = Harness::new(&[]);
    for i in 1..=5 {
        let p = h
            .answer(&form_post("/api/login", "username=bob&password=wrong"))
            .await;
        assert_eq!(p.annotations.route_id, "api-login-fail", "attempt {i}");
        let ch = &p.annotations.state_changes[0];
        assert_eq!(ch.to, if i == 5 { "locked" } else { "anonymous" });
    }
    // Locked: even the right password gets 429; the event is recorded as ignored.
    let p = h
        .answer(&form_post(
            "/api/login",
            "username=bob&password=correct-horse",
        ))
        .await;
    assert_eq!(p.annotations.route_id, "api-login-locked");
    assert_eq!(body(&p), r#"{"error":"locked","attempts":5}"#);
    assert!(p.annotations.state_changes[0].ignored);

    // Another actor is not locked.
    let p = h
        .send_as(
            &form_post("/api/login", "username=eve&password=x"),
            &h.conn,
            "actor-2",
        )
        .await;
    assert_eq!(p.plan().expect("a").annotations.route_id, "api-login-fail");

    // Lock expires after 300 s and the failure counter resets.
    h.env.advance(Duration::from_secs(299));
    let p = h
        .answer(&form_post("/api/login", "username=bob&password=x"))
        .await;
    assert_eq!(p.annotations.route_id, "api-login-locked");
    h.env.advance(Duration::from_secs(2));
    let p = h
        .answer(&form_post(
            "/api/login",
            "username=bob&password=correct-horse",
        ))
        .await;
    assert_eq!(p.annotations.route_id, "api-login-ok");
    assert_eq!(body(&p), r#"{"ok":true,"user":"bob","domain":""}"#);

    let p = h.answer(&get("/api/dashboard")).await;
    assert_eq!(body(&p), "<p>Welcome bob (state authenticated)</p>\n");

    // Authenticated state expires after 1800 s.
    h.env.advance(Duration::from_secs(1801));
    let p = h.answer(&get("/api/dashboard")).await;
    assert_eq!(p.annotations.route_id, "api-dashboard-anon");

    // Logout from any state resets everything.
    let p = h.answer(&form_post("/api/logout", "")).await;
    assert_eq!(
        p.http().expect("http").framing,
        rsh_profile::Framing::NoBody
    );
    assert_eq!(p.annotations.state_changes[0].to, "anonymous");
}

#[tokio::test]
async fn credentials_are_captured() {
    let h = Harness::new(&[]);
    let p = h
        .answer(&form_post(
            "/api/login",
            "username=CORP%5Calice&password=s%E9cret",
        ))
        .await;
    let c = &p.annotations.credentials[0];
    assert_eq!(c.extractor, "login-form");
    assert_eq!(c.credential.mechanism, "form");
    assert_eq!(c.credential.username.as_deref(), Some("alice"));
    assert_eq!(c.credential.domain.as_deref(), Some("CORP"));
    assert_eq!(
        c.credential.secret,
        CapturedSecret::PlaintextBytes {
            password: b"s\xe9cret".to_vec()
        }
    );

    // Basic credentials on any request, even one that misses.
    let o = h
        .send(&get("/nothing").with_header("Authorization", "Basic dXNlcjpjb3JyZWN0LWhvcnNl"))
        .await;
    let m = miss(&o);
    let c = &m.credentials[0];
    assert_eq!(c.extractor, "basic");
    assert_eq!(c.credential.username.as_deref(), Some("user"));
    assert!(matches!(c.decision, rsh_base::AuthDecision::Accept { .. }));
}

// --- Vuln packs --------------------------------------------------------------------------------

#[tokio::test]
async fn packs_are_off_unless_enabled() {
    let h = Harness::new(&[]);
    let p = h
        .answer(&get("/api/download?file=../../etc/hostname"))
        .await;
    assert_eq!(p.annotations.route_id, "api-download");
    assert!(p.annotations.vuln.is_none());
    assert!(h.runtime.seeded_files(PACK, None, None).await.is_err());
    assert_eq!(h.runtime.enabled_packs().count(), 0);
}

#[tokio::test]
async fn pack_stages_annotations_and_handoff() {
    let h = Harness::new(&[PACK]);
    assert_eq!(h.runtime.enabled_packs().collect::<Vec<_>>(), vec![PACK]);

    let p = h
        .answer(&get("/api/download?file=../../../etc/hostname"))
        .await;
    assert_eq!(p.annotations.route_id, "traversal-detect");
    let v = p.annotations.vuln.as_ref().expect("vuln");
    assert_eq!(v.stage, Some(StageSpec::Detect));
    assert_eq!(v.cves, ["CVE-0000-00001"]);
    assert!(p.annotations.handoff.is_none());
    assert_eq!(
        p.annotations.signature.as_deref(),
        Some("sig.illustrative-traversal")
    );
    assert_eq!(body(&p), "gw-edge-01\n");

    let p = h
        .answer(&get(
            "/api/download?file=..%2F..%2Fdata%2Fconfig%2Fusers.db",
        ))
        .await;
    assert_eq!(p.annotations.route_id, "traversal-trigger");
    assert!(p.annotations.handoff.is_some());
    let tokens: Vec<&str> = p
        .annotations
        .honeytokens
        .iter()
        .map(|t| t.token.as_str())
        .collect();
    assert_eq!(tokens, ["admin-hash", "backup-key"]);
    let leaked = body(&p);
    assert!(leaked.contains("admin:admin-hash-for-dcy-illustrative:0"));

    // Seeded files for the virtual filesystem agree with what was disclosed.
    let files = h
        .runtime
        .seeded_files(PACK, Some(&h.conn), Some("actor-1"))
        .await
        .expect("seeded");
    assert_eq!(files[0].path, "/data/config/users.db");
    assert_eq!(text(&files[0].content), leaked);
    assert_eq!(files[0].metadata["mode"], "0600");

    // Outcome stage: the leaked account logs in; hand-off reported, route signature wins.
    let p = h
        .answer(&form_post(
            "/api/login",
            "username=svc-backup&password=whatever",
        ))
        .await;
    assert_eq!(p.annotations.route_id, "traversal-outcome");
    assert_eq!(
        p.annotations.vuln.as_ref().and_then(|v| v.stage),
        Some(StageSpec::Outcome)
    );
    assert_eq!(
        p.annotations
            .handoff
            .as_ref()
            .and_then(|x| x.target.as_deref()),
        Some("illustrative-gateway-rootfs")
    );
    assert_eq!(
        p.annotations.signature.as_deref(),
        Some("sig.illustrative-traversal.login")
    );

    // Before the leak, the same login is an ordinary failure (flow state per actor).
    let p = h
        .send_as(
            &form_post("/api/login", "username=svc-backup&password=x"),
            &h.conn,
            "actor-2",
        )
        .await;
    assert_eq!(p.plan().expect("a").annotations.route_id, "api-login-fail");
}

#[tokio::test]
async fn pack_coherence_and_unknown_packs() {
    let bundle = load_fixture();
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(T0, 1));
    let deps = RuntimeDeps::new(env.clone(), Arc::new(MemoryStateStore::new(env, 100)));
    let cfg = |packs: &[&str]| DecoyConfig {
        decoy_id: "d".into(),
        facts: facts(),
        enabled_packs: packs.iter().map(|s| (*s).to_owned()).collect(),
        state_ttls: Default::default(),
    };
    assert!(matches!(
        Runtime::new(bundle.clone(), cfg(&["nope"]), deps.clone()),
        Err(InstantiateError::UnknownPack(p)) if p == "nope"
    ));

    let profile = replace_in(
        "profile.yaml",
        "build: \"4.2.1-1187\"",
        "build: \"4.3.0-1\"",
    );
    let other_build = load_edited(&[("profile.yaml", Some(&profile))]);
    match Runtime::new(other_build.clone(), cfg(&[PACK]), deps.clone()) {
        Err(InstantiateError::IncoherentPack { pack, build, .. }) => {
            assert_eq!(pack, PACK);
            assert_eq!(build, "4.3.0-1");
        }
        other => panic!("expected incoherent pack, got {other:?}"),
    }
    // Without the pack the same bundle instantiates.
    assert!(Runtime::new(other_build, cfg(&[]), deps).is_ok());
}

#[tokio::test]
async fn missing_facts_are_refused_at_instantiation() {
    let bundle = load_fixture();
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(T0, 1));
    let deps = RuntimeDeps::new(env.clone(), Arc::new(MemoryStateStore::new(env, 100)));
    let mut f = facts();
    f["host"] = serde_json::json!({ "boot_time": "yesterday" });
    let cfg = DecoyConfig {
        decoy_id: "d".into(),
        facts: f,
        enabled_packs: vec![],
        state_ttls: Default::default(),
    };
    match Runtime::new(bundle, cfg, deps) {
        Err(InstantiateError::MissingFacts(list)) => {
            let names: Vec<&str> = list.iter().map(|(p, _)| p.as_str()).collect();
            assert!(names.contains(&"host.name"), "{names:?}");
            assert!(names.contains(&"host.boot_time (as a time)"), "{names:?}");
            let (_, loc) = list
                .iter()
                .find(|(p, _)| p == "host.name")
                .expect("host.name");
            assert_eq!(loc.file, "profile.yaml");
        }
        other => panic!("expected missing facts, got {other:?}"),
    }
}

// --- Failures become misses --------------------------------------------------------------------

#[tokio::test]
async fn handler_paths() {
    let h = Harness::new(&[]);
    let p = h
        .answer(&rsh_profile::HttpRequestView::new(
            "POST",
            "/api/diagnostics",
        ))
        .await;
    assert_eq!(p.annotations.handler.as_deref(), Some("diag"));
    assert!(body(&p).starts_with("handler=diag route=api-diagnostics module="));

    // No handler host: a miss with the layer's degraded answer.
    let bundle = load_fixture();
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(T0, 1));
    let deps = RuntimeDeps::new(env.clone(), Arc::new(MemoryStateStore::new(env, 100)));
    let rt = Runtime::new(
        bundle,
        DecoyConfig {
            decoy_id: "d".into(),
            facts: facts(),
            ..Default::default()
        },
        deps,
    )
    .expect("runtime");
    let conn = ConnInfo::for_test();
    let o = rt
        .respond(
            &rsh_profile::HttpRequestView::new("POST", "/api/diagnostics"),
            &rsh_profile::RequestContext {
                conn: &conn,
                actor: None,
            },
        )
        .await;
    let m = miss(&o);
    assert!(
        matches!(&m.reason, MissReason::HandlerUnavailable { handler, .. } if handler == "diag")
    );
    assert_eq!(
        m.degraded.as_ref().map(|d| d.annotations.route_id.as_str()),
        Some("api-error")
    );

    // A failing handler.
    let routes = replace_in(
        "routes/framework.yaml",
        "config: { mode: ping }",
        "config: { mode: fail }",
    );
    let h = Harness::build(
        load_edited(&[("routes/framework.yaml", Some(&routes))]),
        &[],
        1,
    );
    let o = h
        .send(&rsh_profile::HttpRequestView::new(
            "POST",
            "/api/diagnostics",
        ))
        .await;
    assert!(
        matches!(&miss(&o).reason, MissReason::HandlerFailed { error, .. } if error == "asked to fail")
    );
}

#[tokio::test]
async fn unresolved_honeytoken_is_a_render_miss() {
    let bundle = load_fixture();
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(T0, 1));
    let deps = RuntimeDeps::new(env.clone(), Arc::new(MemoryStateStore::new(env, 100)));
    let rt = Runtime::new(
        bundle,
        DecoyConfig {
            decoy_id: "d".into(),
            facts: facts(),
            ..Default::default()
        },
        deps,
    )
    .expect("runtime");
    let conn = ConnInfo::for_test();
    let o = rt
        .respond(
            &get("/cgi-bin/status"),
            &rsh_profile::RequestContext {
                conn: &conn,
                actor: None,
            },
        )
        .await;
    let m = miss(&o);
    assert!(
        matches!(&m.reason, MissReason::RenderFailed { route, error } if route == "legacy-cgi" && error.contains("banner-key")),
        "{:?}",
        m.reason
    );
    assert_eq!(
        m.degraded.as_ref().map(|d| d.annotations.route_id.as_str()),
        Some("not-found")
    );
}

struct BrokenStore;

impl StateStore for BrokenStore {
    fn get<'a>(
        &'a self,
        _: &'a StateKey,
    ) -> BoxFuture<'a, Result<Option<serde_json::Value>, StateError>> {
        Box::pin(async { Err(StateError::Unavailable("down".into())) })
    }
    fn put<'a>(
        &'a self,
        _: &'a StateKey,
        _: serde_json::Value,
        _: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async { Err(StateError::Unavailable("down".into())) })
    }
    fn put_if_absent<'a>(
        &'a self,
        _: &'a StateKey,
        _: serde_json::Value,
        _: Option<Duration>,
    ) -> BoxFuture<'a, Result<serde_json::Value, StateError>> {
        Box::pin(async { Err(StateError::Unavailable("down".into())) })
    }
    fn increment<'a>(
        &'a self,
        _: &'a StateKey,
        _: i64,
        _: Option<Duration>,
    ) -> BoxFuture<'a, Result<i64, StateError>> {
        Box::pin(async { Err(StateError::Unavailable("down".into())) })
    }
}

#[tokio::test]
async fn state_store_failure_is_a_miss() {
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(T0, 1));
    let rt = Runtime::new(
        load_fixture(),
        DecoyConfig {
            decoy_id: "d".into(),
            facts: facts(),
            ..Default::default()
        },
        RuntimeDeps::new(env, Arc::new(BrokenStore)),
    )
    .expect("runtime");
    let conn = ConnInfo::for_test();
    let o = rt
        .respond(
            &get("/"),
            &rsh_profile::RequestContext {
                conn: &conn,
                actor: None,
            },
        )
        .await;
    assert!(matches!(
        miss(&o).reason,
        MissReason::StateUnavailable { .. }
    ));
}

// --- Determinism, latency, texts ---------------------------------------------------------------

async fn script(h: &Harness) -> Vec<String> {
    let reqs = vec![
        get("/"),
        get("/login.html"),
        get("/api/status"),
        form_post("/api/login", "username=a&password=b"),
        get("/api/download?file=..%2f..%2fdata/config/users.db"),
        get("/api/nope"),
        get("/cgi-bin/status"),
    ];
    let mut out = Vec::new();
    for r in &reqs {
        h.env.advance(Duration::from_millis(1234));
        out.push(serde_json::to_string(&h.send(r).await).expect("json"));
    }
    out
}

#[tokio::test]
async fn deterministic_under_test_env() {
    let a = script(&Harness::with_seed(&[PACK], 42)).await;
    let b = script(&Harness::with_seed(&[PACK], 42)).await;
    assert_eq!(a, b);
    let c = script(&Harness::with_seed(&[PACK], 43)).await;
    assert_ne!(a, c);
    // Same routes, different random values.
    let routes = |v: &[String]| -> Vec<String> {
        v.iter()
            .map(|s| {
                let j: serde_json::Value = serde_json::from_str(s).expect("json");
                j.pointer("/answer/annotations/route_id")
                    .or_else(|| j.pointer("/miss/degraded/annotations/route_id"))
                    .map(ToString::to_string)
                    .unwrap_or_default()
            })
            .collect()
    };
    assert_eq!(routes(&a), routes(&c));
}

#[tokio::test]
async fn latency_samples_stay_in_their_distribution() {
    let h = Harness::new(&[]);
    for _ in 0..200 {
        let d = h.answer(&get("/")).await.delay;
        assert_eq!(d, Duration::from_micros(800));
        let d = h
            .answer(&form_post("/api/login", "username=a&password=b"))
            .await
            .delay;
        assert!(
            d >= Duration::from_micros(20_000) && d <= Duration::from_micros(90_000),
            "{d:?}"
        );
        let d = h.answer(&get("/api/status")).await.delay;
        assert!(
            d >= Duration::from_micros(1_000) && d < Duration::from_micros(20_000),
            "{d:?}"
        );
        h.env.advance(Duration::from_secs(400));
    }
}

#[tokio::test]
async fn profile_texts() {
    let h = Harness::new(&[]);
    let req = TextRequest {
        conn: Some(&h.conn),
        actor: None,
        inputs: &[("peer", b"203.0.113.57")],
    };
    assert_eq!(
        h.runtime
            .render_text("ssh_banner", &req)
            .await
            .expect("banner"),
        b"SSH-2.0-DemoGW_4.2\r\n"
    );
    let motd = text(&h.runtime.render_text("motd", &req).await.expect("motd"));
    assert!(motd.starts_with("Welcome to gw-edge-01 (serial "));
    assert!(motd.ends_with("Login attempt from 203.0.113.57.\n"));
    // The decoy-scoped serial agrees with the HTTP surface.
    let cgi = body(&h.answer(&get("/cgi-bin/status")).await);
    let serial = cgi
        .lines()
        .find_map(|l| l.strip_prefix("serial="))
        .expect("serial");
    assert!(motd.contains(&format!("(serial {serial})")));
    assert!(h.runtime.render_text("nope", &req).await.is_err());
    assert_eq!(
        h.runtime.bundle().text_names().collect::<Vec<_>>(),
        ["ssh_banner", "motd"]
    );
}

#[tokio::test]
async fn state_is_namespaced_per_decoy_and_profile() {
    let h = Harness::new(&[]);
    h.answer(&form_post("/api/login", "username=a&password=b"))
        .await;
    let keys: Vec<StateKey> = h.store.dump().into_keys().collect();
    assert!(
        keys.iter()
            .all(|k| k.decoy == "dcy-illustrative" && k.profile == "illustrative-gateway")
    );
    assert!(keys.iter().any(
        |k| k.name == "flow/login" && k.scope == rsh_profile::ScopeKey::Actor("actor-1".into())
    ));
}

// --- Remaining condition kinds, credential sources and formats ---------------------------------

#[tokio::test]
async fn tls_sni_and_version_conditions() {
    let h = Harness::new(&[]);
    let mut tls = ConnInfo::for_test();
    tls.tls = Some(rsh_base::TlsSummary {
        version: "TLSv1.3".into(),
        cipher_suite: "TLS_AES_128_GCM_SHA256".into(),
        sni: Some("gw.example.test".into()),
        alpn: None,
    });
    let o = h.send_as(&get("/api/info"), &tls, "a").await;
    assert_eq!(o.plan().expect("a").annotations.route_id, "api-info-tls");
    tls.tls.as_mut().expect("tls").sni = Some("other.test".into());
    let o = h.send_as(&get("/api/info"), &tls, "a").await;
    assert_eq!(o.plan().expect("a").annotations.route_id, "api-info");
    let p = h.answer(&get("/api/info").with_version("HTTP/1.0")).await;
    assert_eq!(p.annotations.route_id, "api-info-http10");
    assert_eq!(
        p.http().expect("http").framing,
        rsh_profile::Framing::CloseDelimited
    );
}

#[tokio::test]
async fn header_order_count_and_absence() {
    let h = Harness::new(&[]);
    let probe = |headers: &[(&'static str, &'static str)]| {
        let mut r = rsh_profile::HttpRequestView::new("GET", "/api/probe");
        for (n, v) in headers {
            r = r.with_header(*n, *v);
        }
        r
    };
    let ua_first = probe(&[("User-Agent", "x"), ("Host", "h")]);
    assert_eq!(
        h.answer(&ua_first).await.annotations.route_id,
        "api-probe-ua-first"
    );
    let host_first = probe(&[("Host", "h"), ("User-Agent", "x")]);
    assert_eq!(
        h.answer(&host_first).await.annotations.route_id,
        "api-probe"
    );
    let with_accept = probe(&[("User-Agent", "x"), ("Host", "h"), ("Accept", "*/*")]);
    assert_eq!(
        h.answer(&with_accept).await.annotations.route_id,
        "api-probe"
    );
    let too_many = probe(&[("User-Agent", "x"), ("Host", "h"), ("A", "1"), ("B", "2")]);
    assert_eq!(h.answer(&too_many).await.annotations.route_id, "api-probe");
}

#[tokio::test]
async fn body_conditions() {
    let h = Harness::new(&[]);
    let post = |body: Vec<u8>| {
        rsh_profile::HttpRequestView::new("POST", "/api/upload").with_body(Bytes::from(body))
    };
    let p = h.answer(&post(b"PK\x03\x04rest".to_vec())).await;
    assert_eq!(p.annotations.route_id, "api-upload-zip");
    let loc = header(&p, "Location");
    assert!(
        loc.starts_with("/api/upload/") && loc.len() == "/api/upload/".len() + 8,
        "{loc}"
    );
    let p = h.answer(&post(vec![b'P'; 2000])).await;
    assert_eq!(p.annotations.route_id, "api-upload-too-large");
    let p = h.answer(&post(b"text".to_vec())).await;
    assert_eq!(p.annotations.route_id, "api-upload");
    // Declared length counts even when the engine kept only a prefix.
    let mut big = post(b"PK\x03\x04".to_vec());
    big.body_length = 10_000_000;
    assert_eq!(
        h.answer(&big).await.annotations.route_id,
        "api-upload-too-large"
    );
}

#[tokio::test]
async fn query_cookie_and_flow_var_conditions() {
    let h = Harness::new(&[]);
    let dark = get("/api/prefs?lang=<fr>").with_header("Cookie", "a=1; theme=dark");
    let p = h.answer(&dark).await;
    assert_eq!(p.annotations.route_id, "api-prefs-dark");
    assert_eq!(body(&p), "dark &lt;fr&gt; dark\n");
    let light = get("/api/prefs?lang=fr").with_header("Cookie", "theme=light");
    assert_eq!(h.answer(&light).await.annotations.route_id, "api-prefs");
    assert_eq!(
        h.answer(&get("/api/prefs")).await.annotations.route_id,
        "api-prefs"
    );

    // After an `adm…` user logs in, the flow variable selects the admin route.
    h.answer(&form_post(
        "/api/login",
        "username=admin&password=correct-horse",
    ))
    .await;
    let p = h.answer(&get("/api/prefs")).await;
    assert_eq!(p.annotations.route_id, "api-prefs-admin");
    assert_eq!(body(&p), "admin prefs for admin\n");
}

#[tokio::test]
async fn auth_state_conditions() {
    let h = Harness::new(&[]);
    assert_eq!(
        h.answer(&get("/api/whoami")).await.annotations.route_id,
        "api-whoami"
    );
    let bad = get("/api/whoami").with_header("Authorization", "Basic dXNlcjp3cm9uZw==");
    assert_eq!(
        h.answer(&bad).await.annotations.route_id,
        "api-whoami-rejected"
    );
    let good = get("/api/whoami").with_header("Authorization", "Basic dXNlcjpjb3JyZWN0LWhvcnNl");
    let p = h.answer(&good).await;
    assert_eq!(p.annotations.route_id, "api-whoami-accepted");
    assert_eq!(body(&p), "honey-user (user)\n");

    // Rejected by another extractor: no whoami route applies; near misses are reported.
    let o = h
        .send(&get("/api/whoami?account=ops").with_header("X-Api-Key", "k-123"))
        .await;
    let m = miss(&o);
    assert_eq!(m.credentials[0].extractor, "api-key");
    assert_eq!(m.credentials[0].credential.username.as_deref(), Some("ops"));
    assert!(
        m.near.is_empty(),
        "query string changes the exact key: {:?}",
        m.near
    );
    let o = h
        .send(&get("/api/whoami").with_header("X-Api-Key", "k-123"))
        .await;
    let m = miss(&o);
    assert_eq!(
        m.near,
        ["api-whoami-accepted", "api-whoami-rejected", "api-whoami"]
    );
    assert_eq!(m.credentials[0].credential.username, None);
    assert_eq!(
        m.credentials[0].credential.secret,
        CapturedSecret::Plaintext {
            password: "k-123".into()
        }
    );
}

#[tokio::test]
async fn json_credentials() {
    let h = Harness::new(&[]);
    let req = rsh_profile::HttpRequestView::new("POST", "/api/token")
        .with_header("Content-Type", "application/json")
        .with_header("X-Tenant", "acme")
        .with_body(Bytes::from_static(
            br#"{"user":"bob","secret":"correct-horse","n":1}"#,
        ));
    let p = h.answer(&req).await;
    let c = &p.annotations.credentials[0];
    assert_eq!(c.extractor, "api-token");
    assert_eq!(c.credential.mechanism, "json");
    assert_eq!(c.credential.domain.as_deref(), Some("acme"));
    assert!(matches!(c.decision, rsh_base::AuthDecision::Accept { .. }));
    assert!(body(&p).ends_with(r#","user":"bob"}"#));
}

#[tokio::test]
async fn remaining_formats_and_filters() {
    let h = Harness::new(&[]);
    let b = body(&h.answer(&get("/api/formats")).await);
    let field = |k: &str| -> String {
        b.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .unwrap_or_else(|| panic!("{k} missing in {b}"))
            .to_owned()
    };
    // Expected values computed independently (Python datetime/hashlib/base64).
    assert_eq!(field("rfc850"), "Sunday, 01-Mar-26 12:00:00 GMT");
    assert_eq!(field("asctime"), "Sun Mar  1 11:59:00 2026");
    assert_eq!(field("rfc3339"), "2026-03-01T12:00:00Z");
    assert_eq!(field("epoch_hex"), "0069A42A40");
    assert_eq!(field("boot_unix"), "1772179200");
    assert_eq!(field("fixed"), "Sun, 06 Nov 1994 08:49:37 GMT");
    assert_eq!(field("uptime_hex"), "2db40");
    assert_eq!(field("sha1"), "xy+JWvmq2dODne0xPNkzluNFxJc=");
    assert_eq!(field("sha256"), "-Iypv1FHuX");
    assert_eq!(
        field("filters"),
        "GW-EDGE-01|demogateway|67772d656467652d3031|Z3ctZWRnZS0wMQ==|Z3ctZWRnZS0wMQ|4.2.1|padded"
    );
    let braced = field("guid_braced");
    assert!(braced.len() == 38 && braced.starts_with('{') && braced.ends_with('}'));
    assert_eq!(&braced[15..16], "4", "version 4 nibble");
    let compact = field("guid_compact");
    assert!(compact.len() == 32 && compact.bytes().all(|c| c.is_ascii_hexdigit()));
    let pin = field("pin");
    assert!(pin.len() == 4 && pin.bytes().all(|c| b"2345679ACEFHJK".contains(&c)));
    assert_eq!(field("token").len(), 8);
    let dice: u8 = field("dice").parse().expect("integer");
    assert!((1..=6).contains(&dice));
}

/// Engines spawn `respond` on multi-threaded runtimes: its future must be `Send`, and the
/// runtime shareable.
#[test]
fn respond_future_is_send_and_runtime_is_sync() {
    fn assert_send<T: Send>(_: &T) {}
    fn assert_sync<T: Send + Sync>() {}
    assert_sync::<Runtime>();
    assert_sync::<rsh_profile::Bundle>();
    let h = Harness::new(&[]);
    let req = get("/");
    let ctx = rsh_profile::RequestContext {
        conn: &h.conn,
        actor: None,
    };
    let fut = h.runtime.respond(&req, &ctx);
    assert_send(&fut);
    let text_req = TextRequest::default();
    let text = h.runtime.render_text("motd", &text_req);
    assert_send(&text);
}

// --- Targets rendered from persona facts ---------------------------------------------------------

const RENDERED_ROUTE: &str = r#"
  - id: absolute-root
    layer: webserver
    match: { exact_rendered: { method: GET, target: "http://${fact.host.name}/" } }
    response:
      status: HTTP/1.1 200 OK
      headers:
        - [Content-Length, "0"]
"#;

fn with_rendered_route(route: &str) -> String {
    let routes = std::fs::read_to_string(fixture_dir().join("routes/webserver.yaml"))
        .expect("fixture readable");
    format!("{}\n{route}", routes.trim_end())
}

#[tokio::test]
async fn exact_rendered_targets_are_built_from_facts() {
    let routes = with_rendered_route(RENDERED_ROUTE);
    let bundle = load_edited(&[("routes/webserver.yaml", Some(&routes))]);
    let h = Harness::build(bundle, &[], 7);
    // The fact `host.name` is `gw-edge-01`: the target is indexed as rendered.
    let p = h.answer(&get("http://gw-edge-01/")).await;
    assert_eq!(p.annotations.route_id, "absolute-root");
    assert_eq!(p.annotations.tier, MatchTier::Exact);
    // Any other authority is not this route.
    match h.send(&get("http://gw-edge-02/")).await {
        Outcome::Answer(p) => assert_ne!(p.annotations.route_id, "absolute-root"),
        Outcome::Miss(_) => {}
    }
    // The literal template is never a target.
    match h.send(&get("http://${fact.host.name}/")).await {
        Outcome::Answer(p) => assert_ne!(p.annotations.route_id, "absolute-root"),
        Outcome::Miss(_) => {}
    }
}

#[tokio::test]
async fn exact_rendered_targets_read_facts_only() {
    for (target, needle) in [
        ("http://${server_name}/", "exact_rendered.target"),
        ("http://${req.header.host}/", "exact_rendered.target"),
    ] {
        let route = RENDERED_ROUTE.replace("http://${fact.host.name}/", target);
        let routes = with_rendered_route(&route);
        let err = load_error(&[("routes/webserver.yaml", Some(&routes))]);
        assert!(err.to_string().contains(needle), "{target}: {err}");
    }
    // A fact the decoy lacks is refused at instantiation.
    let routes = with_rendered_route(&RENDERED_ROUTE.replace("host.name", "host.fqdn"));
    let bundle = load_edited(&[("routes/webserver.yaml", Some(&routes))]);
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(T0, 1));
    let deps = RuntimeDeps::new(env.clone(), Arc::new(MemoryStateStore::new(env, 100)));
    let cfg = DecoyConfig {
        decoy_id: "d".into(),
        facts: facts(),
        enabled_packs: vec![],
        state_ttls: Default::default(),
    };
    match Runtime::new(bundle, cfg, deps) {
        Err(InstantiateError::MissingFacts(list)) => {
            assert!(
                list.iter().any(|(p, _)| p.contains("host.fqdn")),
                "{list:?}"
            );
        }
        other => panic!("expected missing facts, got {other:?}"),
    }
}

// --- Answers before the body -------------------------------------------------------------------

const EARLY_ROUTES: &str = r#"
  - id: early-refusal
    layer: webserver
    match: { exact: { method: POST, target: /upload } }
    before_body: {}
    response:
      status: HTTP/1.1 405 Not Allowed
      headers:
        - [Content-Length, "0"]
      connection: close
  - id: early-desync
    layer: webserver
    match: { exact: { method: PUT, target: /upload } }
    before_body: { body: ignore }
    response:
      status: HTTP/1.1 400 Bad Request
      headers:
        - [Content-Length, "0"]
"#;

fn post(target: &str, body: &str) -> rsh_profile::HttpRequestView {
    let mut v =
        rsh_profile::HttpRequestView::new("POST", Bytes::copy_from_slice(target.as_bytes()))
            .with_header("Host", "gw.example.test")
            .with_header("Content-Length", body.len().to_string());
    v.body = Bytes::copy_from_slice(body.as_bytes());
    v.body_length = body.len() as u64;
    v
}

#[tokio::test]
async fn before_body_routes_answer_on_the_head() {
    let routes = with_rendered_route(EARLY_ROUTES);
    let bundle = load_edited(&[("routes/webserver.yaml", Some(&routes))]);
    let h = Harness::build(bundle, &[], 7);
    let ctx = rsh_profile::RequestContext {
        conn: &h.conn,
        actor: None,
    };
    let early = h
        .runtime
        .respond_before_body(&post("/upload", ""), &ctx)
        .await
        .expect("an early answer");
    assert_eq!(early.plan.annotations.route_id, "early-refusal");
    assert_eq!(early.body, rsh_profile::spec::BodyFate::Drain);
    assert_eq!(early.plan.connection, ConnectionDisposition::Close);

    let mut put = post("/upload", "");
    put.method = Bytes::from_static(b"PUT");
    let early = h.runtime.respond_before_body(&put, &ctx).await.unwrap();
    assert_eq!(early.body, rsh_profile::spec::BodyFate::Ignore);

    // Other routes wait for the body; the complete request is answered as usual.
    assert!(
        h.runtime
            .respond_before_body(&post("/api/login", "a=b"), &ctx)
            .await
            .is_none()
    );
    // The same early route also answers a complete request.
    assert_eq!(
        h.answer(&post("/upload", "x=1")).await.annotations.route_id,
        "early-refusal"
    );
}

#[tokio::test]
async fn bundles_without_before_body_never_answer_early() {
    let h = Harness::new(&[]);
    let ctx = rsh_profile::RequestContext {
        conn: &h.conn,
        actor: None,
    };
    assert!(
        h.runtime
            .respond_before_body(&post("/login.html", ""), &ctx)
            .await
            .is_none()
    );
}

#[test]
fn before_body_rejects_unknown_fates() {
    let routes = with_rendered_route(&EARLY_ROUTES.replace("ignore", "maybe"));
    let err = load_error(&[("routes/webserver.yaml", Some(&routes))]);
    assert!(err.to_string().contains("before_body"), "{err}");
}

// --- Digest nonces -----------------------------------------------------------------------------

const DIGEST_EXTRACTOR: &str = r#"credentials:
  - id: digest
    when: { path: { equals: /secure } }
    mechanism: http-digest
    scheme:
      digest:
        realm: "gw"
        algorithms: [md5]
        nonce: { bytes: 16, encoding: hex, lifetime_secs: 300 }
"#;

const DIGEST_ROUTES: &str = r#"
  - id: secure-ok
    layer: framework
    match: { exact: { method: GET, target: /secure } }
    priority: 3
    when: { auth: { state: accepted, extractor: digest } }
    response:
      status: HTTP/1.1 200 OK
      headers:
        - [Content-Length, "0"]
  - id: secure-mismatch
    layer: framework
    match: { exact: { method: GET, target: /secure } }
    priority: 2
    when: { auth: { state: failed, extractor: digest, failure: mismatch } }
    response:
      status: HTTP/1.1 400 Bad Request
      headers:
        - [Content-Length, "0"]
  - id: secure
    layer: framework
    match: { exact: { method: GET, target: /secure } }
    response:
      status: HTTP/1.1 401 Unauthorized
      headers:
        - [WWW-Authenticate, 'Digest realm="gw", nonce="${auth.challenge}"']
        - [Content-Length, "0"]
"#;

fn digest_harness(seed: u64) -> Harness {
    let profile = replace_in("profile.yaml", "credentials:\n", DIGEST_EXTRACTOR);
    let bundle = load_edited(&[
        ("profile.yaml", Some(&profile)),
        (
            "routes/webserver.yaml",
            Some(&with_rendered_route(DIGEST_ROUTES)),
        ),
    ]);
    Harness::build(bundle, &[], seed)
}

/// `Authorization` for `GET /secure` (RFC 2069 form: MD5, no `qop`).
fn digest_authorization(user: &str, password: &str, nonce: &str) -> String {
    use md5::{Digest, Md5};
    let h = |s: String| hex::encode(Md5::digest(s.as_bytes()));
    let ha1 = h(format!("{user}:gw:{password}"));
    let ha2 = h("GET:/secure".to_owned());
    let response = h(format!("{ha1}:{nonce}:{ha2}"));
    format!(
        r#"Digest username="{user}", realm="gw", nonce="{nonce}", uri="/secure", response="{response}""#
    )
}

async fn digest_nonce(h: &Harness) -> String {
    let p = h.answer(&get("/secure")).await;
    assert_eq!(p.annotations.route_id, "secure");
    let challenge = header(&p, "WWW-Authenticate");
    let nonce = challenge
        .split("nonce=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("nonce in the challenge")
        .to_owned();
    assert_eq!(
        nonce.len(),
        2 * 16,
        "16 bytes (issue time and keyed hash), in hex"
    );
    nonce
}

#[tokio::test]
async fn digest_nonces_verify_with_the_key_of_the_runtime_that_issued_them() {
    let h = digest_harness(7);
    // The key is drawn once: a nonce issued by one request verifies on a later one.
    let nonce = digest_nonce(&h).await;
    h.env.advance(Duration::from_secs(5));
    let second = digest_nonce(&h).await;
    let ok = get("/secure").with_header(
        "Authorization",
        digest_authorization("alice", "correct-horse", &nonce),
    );
    let p = h.answer(&ok).await;
    assert_eq!(p.annotations.route_id, "secure-ok");
    assert!(matches!(
        p.annotations.credentials[0].decision,
        rsh_base::AuthDecision::Accept { .. }
    ));
    let ok = get("/secure").with_header(
        "Authorization",
        digest_authorization("alice", "correct-horse", &second),
    );
    assert_eq!(h.answer(&ok).await.annotations.route_id, "secure-ok");

    // Another runtime (another key) did not issue it.
    let other = digest_harness(8);
    let replayed = get("/secure").with_header(
        "Authorization",
        digest_authorization("alice", "correct-horse", &nonce),
    );
    assert_eq!(
        other.answer(&replayed).await.annotations.route_id,
        "secure-mismatch"
    );
}

// --- HEAD answered as GET ----------------------------------------------------------------------

fn head_of(target: &str) -> rsh_profile::HttpRequestView {
    rsh_profile::HttpRequestView::new("HEAD", Bytes::copy_from_slice(target.as_bytes()))
        .with_header("Host", "gw.example.test")
}

#[tokio::test]
async fn head_as_get_answers_a_head_with_the_get_route_and_no_body() {
    // Off (the default): no route answers this HEAD.
    let off = Harness::new(&[]);
    miss(&off.send(&head_of("/api/users/7")).await);

    let profile = replace_in("profile.yaml", "format:", "head_as_get: true\nformat:");
    let on = Harness::build(load_edited(&[("profile.yaml", Some(&profile))]), &[], 7);
    let got = on.answer(&get("/api/users/7")).await;
    let head = on.answer(&head_of("/api/users/7")).await;
    assert_eq!(head.annotations.route_id, "api-user");
    assert_eq!(
        header(&head, "Content-Length"),
        header(&got, "Content-Length")
    );
    // The GET's head, byte for byte, and nothing after it.
    assert!(head.wire_bytes().ends_with(b"\r\n\r\n"));
    assert!(got.wire_bytes().starts_with(&head.wire_bytes()));
    assert!(got.wire_bytes().len() > head.wire_bytes().len());

    // A chunked answer sends no chunk.
    let head = on.answer(&head_of("/api/status")).await;
    assert_eq!(head.annotations.route_id, "api-status");
    assert!(head.wire_bytes().ends_with(b"\r\n\r\n"));

    // A miss: the degraded answer is bodiless too.
    let o = on.send(&head_of("/no/such/page")).await;
    let degraded = miss(&o).degraded.as_ref().expect("fallback");
    assert!(degraded.wire_bytes().ends_with(b"\r\n\r\n"));
    let o = on.send(&get("/no/such/page")).await;
    let full = miss(&o).degraded.as_ref().expect("fallback");
    assert!(!full.wire_bytes().ends_with(&degraded.wire_bytes()));
    assert_eq!(
        header(degraded, "Content-Length"),
        header(full, "Content-Length")
    );
}

// --- Request forms -----------------------------------------------------------------------------

#[tokio::test]
async fn a_route_with_forms_answers_those_forms_and_no_other() {
    let route = replace_in(
        "routes/webserver.yaml",
        "    match: { exact: { method: GET, target: /help.html } }\n",
        "    match: { exact: { method: GET, target: /help.html } }\n    forms:\n      - { version: HTTP/1.1, host: name }\n      - { version: HTTP/1.1, host: name, connection: close }\n",
    );
    let bundle = load_edited(&[("routes/webserver.yaml", Some(&route))]);
    let h = Harness::build(bundle, &[], 1);
    for request in [
        get("/help.html"),
        get("/help.html").with_header("Connection", "Close"),
        get("/help.html").with_header("User-Agent", "anything"),
    ] {
        assert_eq!(h.answer(&request).await.annotations.route_id, "help-page");
    }
    let mut old = get("/help.html");
    old.version = Bytes::from_static(b"HTTP/1.0");
    for request in [
        old,
        get("/help.html").with_header("Connection", "keep-alive"),
        get("/help.html").with_header("Expect", "100-continue"),
        get("/help.html").with_header("Content-Length", "4"),
        rsh_profile::HttpRequestView::new("GET", "/help.html"),
    ] {
        let o = h.send(&request).await;
        let m = miss(&o);
        assert_eq!(
            m.reason,
            MissReason::UncapturedForm {
                route: "help-page".to_owned()
            },
            "{request:?}"
        );
        assert_eq!(m.near, vec!["help-page".to_owned()]);
        // The persona's rule answers, not the route.
        assert_ne!(
            m.degraded.as_ref().map(|d| d.annotations.route_id.as_str()),
            Some("help-page")
        );
    }
}

// --- HTTP/2 and HEAD ---------------------------------------------------------------------------

#[tokio::test]
async fn an_http2_request_takes_the_http11_keep_alive_forms_and_conditions() {
    let route = "routes:
  - id: v11-only
    layer: framework
    match: { exact: { method: POST, target: /api/v11 } }
    forms: [{ version: HTTP/1.1, host: name, body: { length: { min: 1, max: 64 } } }]
    when: { version: { equals: HTTP/1.1 } }
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, \"0\"]]
  - id: closing-only
    layer: framework
    match: { exact: { method: GET, target: /api/closing } }
    forms: [{ version: HTTP/1.1, host: name, connection: close }, { version: HTTP/1.0, host: name }]
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, \"0\"]]
";
    let h = Harness::build(load_edited(&[("routes/h2.yaml", Some(route))]), &[], 1);
    let over_h2 = |method: &'static str, target: &'static str, body: &'static [u8]| {
        let mut r = get(target);
        r.method = Bytes::from_static(method.as_bytes());
        r.version = Bytes::from_static(b"HTTP/2");
        r.body = Bytes::from_static(body);
        r.body_length = body.len() as u64;
        r
    };
    // A body that HTTP/2 frames without a Content-Length is one of its length.
    let p = h.answer(&over_h2("POST", "/api/v11", b"x=1")).await;
    assert_eq!(p.annotations.route_id, "v11-only");
    // Only forms of a kept HTTP/1.1 connection are taken.
    miss(&h.send(&over_h2("GET", "/api/closing", b"")).await);
    // An HTTP/1 request line that names HTTP/2 is not an HTTP/2 request.
    let spelled = over_h2("POST", "/api/v11", b"x=1").with_anomaly("bad-version");
    miss(&h.send(&spelled).await);
}

#[tokio::test]
async fn a_head_is_never_answered_with_a_body() {
    let route = "routes:
  - id: head-with-body
    layer: framework
    match: { exact: { method: HEAD, target: /api/body } }
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, \"${body.length}\"]]
      body: { literal: \"never sent\" }
  - id: head-raw
    layer: framework
    match: { exact: { method: HEAD, target: /api/raw } }
    response:
      raw: { literal: \"HTTP/1.1 200 OK\\r\\nContent-Length: 10\\r\\n\\r\\nnever sent\" }
      connection: close
  - id: head-raw-bare
    layer: framework
    match: { exact: { method: HEAD, target: /api/bare } }
    response:
      raw: { literal: \"never sent\" }
      connection: close
";
    let bundle = load_edited(&[("routes/head.yaml", Some(route))]);
    let h = Harness::build(bundle, &[], 1);
    for (target, wire) in [
        (
            "/api/body",
            &b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"[..],
        ),
        (
            "/api/raw",
            &b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"[..],
        ),
        ("/api/bare", &b""[..]),
    ] {
        let mut request = get(target);
        request.method = Bytes::from_static(b"HEAD");
        let p = h.answer(&request).await;
        assert_eq!(p.message.expect("message").wire_bytes(), wire, "{target}");
    }
}

// --- Persona facts in conditions ---------------------------------------------------------------

#[tokio::test]
async fn a_field_condition_compares_with_persona_facts() {
    // The answer of an account the decoy has: whatever the decoy's name for it.
    let route = replace_in(
        "routes/webserver.yaml",
        "routes:\n",
        "routes:\n  - id: known-account\n    layer: webserver\n    match: { exact: { method: POST, target: /who } }\n    priority: 5\n    when: { field: { from: form, name: user, fact: [product.ssh_version, host.name] } }\n    response:\n      status: HTTP/1.1 200 OK\n      headers:\n        - [Content-Length, \"0\"]\n",
    );
    let bundle = load_edited(&[("routes/webserver.yaml", Some(&route))]);
    let h = Harness::build(bundle.clone(), &[], 1);
    let asked = |body: &'static str| {
        let mut r = get("/who").with_header("Content-Type", "application/x-www-form-urlencoded");
        r.method = Bytes::from_static(b"POST");
        r.body = Bytes::from_static(body.as_bytes());
        r
    };
    for known in ["user=gw-edge-01", "user=4.2", "user=gw%2Dedge%2D01&pwd=x"] {
        let o = h.answer(&asked(known)).await;
        assert_eq!(o.annotations.route_id, "known-account", "{known}");
    }
    for unknown in ["user=GW-EDGE-01", "user=root", "user=", "pwd=gw-edge-01"] {
        let o = h.send(&asked(unknown)).await;
        miss(&o);
    }
    // A decoy without the fact is refused, like for a template that reads it.
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(T0, 1));
    let deps = RuntimeDeps::new(env.clone(), Arc::new(MemoryStateStore::new(env, 100)));
    let mut f = facts();
    f["host"] = serde_json::json!({ "boot_time": "2026-02-27T08:00:00Z" });
    let cfg = DecoyConfig {
        decoy_id: "d".into(),
        facts: f,
        enabled_packs: vec![],
        state_ttls: Default::default(),
    };
    match Runtime::new(bundle, cfg, deps) {
        Err(InstantiateError::MissingFacts(list)) => {
            assert!(list.iter().any(|(p, _)| p == "host.name"), "{list:?}");
        }
        other => panic!("expected missing facts, got {other:?}"),
    }
}

#[tokio::test]
async fn the_degraded_answer_to_a_head_has_no_body() {
    let h = Harness::new(&[]);
    let mut request = get("/no-such-thing");
    let shown = h.send(&request).await;
    let get_body = body(miss(&shown).degraded.as_ref().expect("degraded"));
    assert!(!get_body.is_empty());
    request.method = Bytes::from_static(b"HEAD");
    let o = h.send(&request).await;
    let d = miss(&o).degraded.as_ref().expect("degraded");
    let wire = d.message.as_ref().expect("message").wire_bytes();
    let head_end = wire
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a head");
    assert_eq!(wire.len(), head_end + 4, "{}", text(&wire));
}

#[tokio::test]
async fn a_miss_over_tls_takes_the_fallback_of_that_surface() {
    // As in `no_layer_miss`: no layer claims the path, so the profile's fallback applies.
    let narrowed = replace_in(
        "profile.yaml",
        "  - id: framework\n    description: Application framework behind the web server.\n",
        "  - id: framework\n    description: Application framework behind the web server.\n    answers_when: { path: { prefix: /api/v2/ } }\n",
    );
    let both = "miss:\n  fallback: not-found\n";
    assert!(narrowed.contains(both));
    let split = |tls: &str| narrowed.replacen(both, &format!("{both}  tls_fallback: {tls}\n"), 1);
    let degraded = |o: &Outcome| {
        let plan = miss(o).degraded.as_ref().expect("degraded");
        plan.annotations.route_id.clone()
    };
    let request = get("/api/status");
    let mut conn = ConnInfo::for_test();
    conn.tls = Some(rsh_base::TlsSummary::default());

    let profile = split("kernel-bad-request");
    let h = Harness::build(load_edited(&[("profile.yaml", Some(&profile))]), &[], 7);
    assert_eq!(degraded(&h.send(&request).await), "not-found");
    let over_tls = h.send_as(&request, &conn, "actor").await;
    assert_eq!(degraded(&over_tls), "kernel-bad-request");

    // Without the second rule, one answer on both.
    let h = Harness::build(load_edited(&[("profile.yaml", Some(&narrowed))]), &[], 7);
    let over_tls = h.send_as(&request, &conn, "actor").await;
    assert_eq!(degraded(&over_tls), "not-found");

    // A route the profile does not have is refused.
    let unknown = split("nowhere");
    let e = load_error(&[("profile.yaml", Some(&unknown))]);
    assert!(e.to_string().contains("nowhere"), "{e}");
}

// --- Spellings treated as one (`canonical`) ----------------------------------------------------

const CANONICAL: &str = "canonical:\n  path: [percent_decode_unreserved, merge_slashes, dot_segments]\n  absolute_form: true\nformat:";

#[tokio::test]
async fn a_spelling_the_profile_treats_as_another_takes_its_exact_route() {
    // Off (the default): the spelling is a request of its own.
    let off = Harness::new(&[]);
    for spelled in ["/api//info", "/api/%69nfo"] {
        miss(&off.send(&get(spelled)).await);
    }

    let profile = replace_in("profile.yaml", "format:", CANONICAL);
    let on = Harness::build(load_edited(&[("profile.yaml", Some(&profile))]), &[], 7);
    let plain = on.answer(&get("/api/info")).await;
    for spelled in [
        "/api//info",
        "//api/info",
        "/api/%69nfo",
        "/api/x/../info",
        "/api/./info",
        "http://other.example/api/info",
        "HTTPS://gw.example.test//api/info",
    ] {
        let got = on.answer(&get(spelled)).await;
        assert_eq!(
            got.annotations.route_id, plain.annotations.route_id,
            "{spelled}"
        );
    }
    // The query is kept as sent: it is part of the key.
    let o = on.send(&get("/api//info?x=1")).await;
    miss(&o);
    // Spellings the steps refuse stay what they are.
    for refused in [
        "/api/%2e%2e/%2e%2e/api/info",
        "/../api/info",
        "/api/%zz/../info",
        "/api/%",
        "api/info",
        "*",
    ] {
        // Whatever else answers them, the route of `/api/info` does not.
        if let Outcome::Answer(plan) = on.send(&get(refused)).await {
            assert_ne!(
                plan.annotations.route_id, plain.annotations.route_id,
                "{refused}"
            );
        }
    }
    // Case and a final slash matter until a step says otherwise.
    miss(&on.send(&get("/API/info")).await);
    miss(&on.send(&get("/api/info/")).await);
}

#[test]
fn canonical_target_is_what_the_steps_make_of_it() {
    use rsh_profile::canonical_target;
    use rsh_profile::spec::{CanonicalSpec, CanonicalStep as S};
    let spec = |path: &[S]| CanonicalSpec {
        path: path.to_vec(),
        absolute_form: false,
        address_host: false,
    };
    let none = CanonicalSpec::default();
    assert!(canonical_target(&none, b"//a").is_none());
    let merge = spec(&[S::MergeSlashes]);
    assert_eq!(
        canonical_target(&merge, b"//a//b?q=//1").unwrap(),
        b"/a/b?q=//1"
    );
    assert!(canonical_target(&merge, b"/a/b").is_none());
    let all = spec(&[
        S::PercentDecode,
        S::MergeSlashes,
        S::DotSegments,
        S::BackslashToSlash,
        S::Lowercase,
        S::TrailingSlash,
    ]);
    assert_eq!(canonical_target(&all, b"/A/%2e/B/").unwrap(), b"/a/b");
    assert!(canonical_target(&all, b"/%3f").is_none());
    assert!(
        canonical_target(&all, b"/%252e%252e/a").is_none(),
        "no decoding twice"
    );
    assert!(canonical_target(&all, b"/%00").is_none());
    assert!(canonical_target(&all, b"/a/../..").is_none());
    assert!(
        canonical_target(&all, b"http://h/a").is_none(),
        "absolute form not enabled"
    );
}

// --- A value of the body echoed, and a value of the captured instance ---------------------------

const XML_ROUTE: &str = "routes:
  - id: api-xml-echo
    layer: framework
    match: { exact: { method: POST, target: /api/xml } }
    response:
      status: HTTP/1.1 200 OK
      headers:
        - [Content-Length, \"${body.length}\"]
        - [X-Boot, \"${boot}\"]
      body: { text: \"no method ${req.xml.methodName}\\n\" }
    vars:
      boot:
        random: { hex: { bytes: 6 } }
        scope: decoy
        reference: 0011aabbccdd
";

#[tokio::test]
async fn an_element_of_an_xml_body_is_echoed() {
    let bundle = load_edited(&[("routes/xml.yaml", Some(XML_ROUTE))]);
    let h = Harness::build(bundle, &[], 7);
    let post = |body: &str| {
        HttpRequestView::new("POST", Bytes::from_static(b"/api/xml"))
            .with_header("Host", "gw.example.test")
            .with_header("Content-Length", body.len().to_string())
            .with_body(Bytes::copy_from_slice(body.as_bytes()))
    };
    for (sent, echoed) in [
        (
            "<methodCall><methodName>a.b</methodName></methodCall>",
            "a.b",
        ),
        ("<?xml version=\"1.0\"?>\n<methodName></methodName>", ""),
        // The first element of the name that holds no element.
        (
            "<methodName><x/></methodName><methodName>y</methodName>",
            "y",
        ),
        ("<methodName>unclosed", ""),
        ("not xml at all", ""),
    ] {
        let p = h.answer(&post(sent)).await;
        assert_eq!(body(&p), format!("no method {echoed}\n"), "{sent}");
    }
}

#[tokio::test]
async fn a_value_of_the_captured_instance_is_rendered_only_when_asked_for() {
    let bundle = load_edited(&[("routes/xml.yaml", Some(XML_ROUTE))]);
    let boot = |p: &rsh_profile::ResponsePlan| header(p, "X-Boot");
    let request = HttpRequestView::new("POST", Bytes::from_static(b"/api/xml"))
        .with_header("Host", "gw.example.test");

    let decoy = Harness::build(bundle.clone(), &[], 7);
    let drawn = boot(&decoy.answer(&request).await);
    assert_eq!(drawn.len(), 12);
    assert_ne!(drawn, "0011aabbccdd");
    // Drawn once for the decoy.
    assert_eq!(boot(&decoy.answer(&request).await), drawn);

    let env = Arc::new(TestEnv::new(T0, 7));
    let dyn_env: Arc<dyn Env> = env.clone();
    let store = Arc::new(MemoryStateStore::new(dyn_env.clone(), 100));
    let lab = Runtime::new(
        bundle,
        DecoyConfig {
            decoy_id: "lab".to_owned(),
            facts: facts(),
            enabled_packs: Vec::new(),
            state_ttls: Default::default(),
        },
        RuntimeDeps::new(dyn_env, store).with_reference_values(),
    )
    .expect("runtime");
    let conn = ConnInfo::for_test();
    let got = lab
        .respond(
            &request,
            &RequestContext {
                conn: &conn,
                actor: None,
            },
        )
        .await;
    let Outcome::Answer(p) = got else {
        panic!("a miss")
    };
    assert_eq!(boot(&p), "0011aabbccdd");
}

#[tokio::test]
async fn an_address_as_host_is_served_as_a_name_when_the_profile_says_so() {
    let route = "routes:
  - id: api-named
    layer: framework
    match: { exact: { method: GET, target: /api/named } }
    forms: [{ version: HTTP/1.1, host: name }]
    response:
      status: HTTP/1.1 200 OK
      headers: [[Content-Length, \"${body.length}\"]]
      body: { text: \"asked as ${req.host}\\n\" }
";
    let with_address = || {
        HttpRequestView::new("GET", Bytes::from_static(b"/api/named"))
            .with_header("Host", "192.0.2.7:8080")
    };
    let off = load_edited(&[("routes/named.yaml", Some(route))]);
    miss(&Harness::build(off, &[], 7).send(&with_address()).await);

    let profile = replace_in(
        "profile.yaml",
        "format:",
        "canonical:\n  address_host: true\nformat:",
    );
    let on = load_edited(&[
        ("routes/named.yaml", Some(route)),
        ("profile.yaml", Some(&profile)),
    ]);
    let h = Harness::build(on, &[], 7);
    // The answer is rendered for the request as it was sent.
    assert_eq!(
        body(&h.answer(&with_address()).await),
        "asked as 192.0.2.7:8080\n"
    );
    // Only a Host that is an address.
    let empty = HttpRequestView::new("GET", Bytes::from_static(b"/api/named"));
    miss(&h.send(&empty).await);
}

#[tokio::test]
async fn a_header_is_compared_with_a_value_made_of_facts() {
    let route = |id: &str, extra: &str, status: &str| {
        format!(
            "  - id: {id}
    layer: framework
    match: {{ exact: {{ method: GET, target: /api/validated }} }}
{extra}    response:
      status: HTTP/1.1 {status}
      headers: [[Content-Length, \"0\"]]
"
        )
    };
    let harness = |list: bool, piece: &str| {
        let when = format!(
            "    priority: 5
    when:
      header_facts:
        name: If-None-Match
        equals: [{{ literal: '\"' }}, {{ fact: {piece} }}, {{ literal: '\"' }}]
        list: {list}
"
        );
        let routes = format!(
            "routes:\n{}{}",
            route("unchanged", &when, "304 Not Modified"),
            route("page", "", "200 OK")
        );
        Harness::build(
            load_edited(&[("routes/validated.yaml", Some(&routes))]),
            &[],
            7,
        )
    };
    let quoting = |v: &str| get("/api/validated").with_header("If-None-Match", v.to_owned());
    let which = |p: rsh_profile::ResponsePlan| p.annotations.route_id;

    // The fact `host.name` is `gw-edge-01`.
    let one = harness(false, "host.name");
    for (value, route) in [
        ("\"gw-edge-01\"", "unchanged"),
        ("\"gw-edge-02\"", "page"),
        ("gw-edge-01", "page"),
        ("\"gw-edge-01\"x", "page"),
        ("\"a\", \"gw-edge-01\"", "page"),
    ] {
        assert_eq!(which(one.answer(&quoting(value)).await), route, "{value}");
    }
    assert_eq!(which(one.answer(&get("/api/validated")).await), "page");

    let listed = harness(true, "host.name");
    for (value, route) in [
        ("\"a\", \"gw-edge-01\"", "unchanged"),
        ("\"gw-edge-01\",\"b\"", "unchanged"),
        ("\"a\", \"b\"", "page"),
        ("", "page"),
    ] {
        assert_eq!(
            which(listed.answer(&quoting(value)).await),
            route,
            "{value}"
        );
    }

    // A fact the decoy does not have equals nothing.
    let unknown = harness(false, "host.fqdn");
    assert_eq!(which(unknown.answer(&quoting("\"\"")).await), "page");
}

#[tokio::test]
async fn the_host_is_named_without_its_port() {
    let route = "routes:
  - id: api-footer
    layer: framework
    match: { exact: { method: GET, target: /api/footer } }
    response:
      status: HTTP/1.1 404 Not Found
      headers: [[Content-Length, \"${body.length}\"]]
      body: { text: \"Server at ${req.host_name | html} Port 80\\n\" }
";
    let h = Harness::build(load_edited(&[("routes/footer.yaml", Some(route))]), &[], 7);
    for (host, named) in [
        ("a.example", "a.example"),
        ("a.example:8080", "a.example"),
        ("[2001:db8::1]:80", "[2001:db8::1]"),
        ("<b>:1", "&lt;b&gt;"),
    ] {
        let request = HttpRequestView::new("GET", Bytes::from_static(b"/api/footer"))
            .with_header("Host", host);
        assert_eq!(
            body(&h.answer(&request).await),
            format!("Server at {named} Port 80\n"),
            "{host}"
        );
    }
}
