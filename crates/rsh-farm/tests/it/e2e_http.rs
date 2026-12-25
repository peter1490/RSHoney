//! End to end: a farm node started from a signed desired-state file, serving rsh-profile's
//! illustrative bundle over clear HTTP/1, TLS + HTTP/1 and TLS + HTTP/2.

use crate::common;

use common::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clear_http1_matches_golden_and_events_validate() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let report = farm.node().report().unwrap_or_else(|| panic!("no report"));
    assert_eq!(report.added.len(), 1, "{report:?}");

    let addr = farm.http_addr();
    let got = http_once(addr, &get_request("/favicon.ico")).await;
    assert_eq!(got, golden("favicon.http"), "favicon bytes");
    let got = http_once(addr, &get_request("/static/app%2Dmain.js")).await;
    assert_eq!(got, golden("static-script.http"), "static-script bytes");

    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 2, "{http:?}");
    for e in &http {
        assert_eq!(
            e.pointer("/rshoney/response/source")
                .and_then(|v| v.as_str()),
            Some("replica")
        );
        assert_eq!(
            e.pointer("/rshoney/response/basis")
                .and_then(|v| v.as_str()),
            Some("exact")
        );
        assert_eq!(
            e.pointer("/rshoney/decoy/id").and_then(|v| v.as_str()),
            Some(farm.fleet.decoy.to_string().as_str())
        );
        assert_eq!(
            e.pointer("/rshoney/decoy/profile").and_then(|v| v.as_str()),
            Some(PROFILE)
        );
        assert!(e.pointer("/source/ip").is_some(), "{e}");
    }
    // Every session has a summary with a manifest that verifies.
    let key = farm.node().manifest_key();
    for s in summaries(&events) {
        let digest = s
            .pointer("/rshoney/capture/manifest_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("no manifest in {s}"));
        let bytes = farm
            .object(digest)
            .unwrap_or_else(|| panic!("manifest not stored"));
        let m = rsh_recorder::verify_manifest_json(&bytes, std::slice::from_ref(&key))
            .unwrap_or_else(|e| panic!("manifest: {e}"));
        assert_eq!(m.session_id, session_of(s));
    }
    let report = farm.stop().await;
    assert!(report.drained, "{report:?}");
}

fn str_at<'a>(e: &'a serde_json::Value, p: &str) -> Option<&'a str> {
    e.pointer(p).and_then(|v| v.as_str())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_http1_matches_golden_and_reports_the_handshake() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let mut tls = tls_connect(farm.https_addr(), &[b"http/1.1"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    use tokio::io::AsyncWriteExt;
    tls.write_all(&get_request("/favicon.ico"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let got = read_response(&mut tls).await;
    assert_eq!(got, golden("favicon.http"));
    // A second request on the same connection.
    tls.write_all(&get_request("/static/app%2Dmain.js"))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let got = read_response(&mut tls).await;
    assert_eq!(got, golden("static-script.http"));
    drop(tls);

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let tls_events = of_dataset(&events, "rshoney.tls");
    assert_eq!(tls_events.len(), 1, "{tls_events:?}");
    let t = tls_events[0];
    assert!(
        str_at(t, "/tls/client/ja4").is_some_and(|s| !s.is_empty()),
        "{t}"
    );
    assert!(
        str_at(t, "/tls/client/ja3").is_some_and(|s| !s.is_empty()),
        "{t}"
    );
    // The ClientHello is stored as an object and the event references it.
    let hello = str_at(t, "/rshoney/tls/client_hello/sha256").unwrap_or_else(|| panic!("{t}"));
    let stored = farm
        .object(hello)
        .unwrap_or_else(|| panic!("client hello not stored"));
    assert_eq!(
        stored.first(),
        Some(&0x01),
        "a ClientHello handshake message"
    );
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 2);
    assert!(http.iter().all(|e| session_of(e) == session_of(t)));
    let summary = summaries(&events)[0];
    let digest =
        str_at(summary, "/rshoney/capture/manifest_sha256").unwrap_or_else(|| panic!("{summary}"));
    let bytes = farm
        .object(digest)
        .unwrap_or_else(|| panic!("manifest not stored"));
    let key = farm.node().manifest_key();
    rsh_recorder::verify_manifest_json(&bytes, std::slice::from_ref(&key))
        .unwrap_or_else(|e| panic!("manifest: {e}"));
    // What the workers read to know that this node marks the bytes it offers again.
    assert_eq!(
        summary.pointer("/rshoney/capture/marks_reoffers"),
        Some(&serde_json::Value::Bool(true)),
        "{summary}"
    );
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_http2_serves_the_profile() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let tls = tls_connect(farm.https_addr(), &[b"h2", b"http/1.1"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (client, conn) = h2::client::handshake(tls)
        .await
        .unwrap_or_else(|e| panic!("h2 handshake: {e}"));
    let driver = tokio::spawn(conn);
    let mut client = client.ready().await.unwrap_or_else(|e| panic!("{e}"));
    for (path, golden_name) in [
        ("/favicon.ico", "favicon.http"),
        ("/api/nope", "miss-api.http"),
    ] {
        let req = http::Request::builder()
            .method("GET")
            .uri(format!("https://{HOST}{path}"))
            .header("user-agent", "rsh-farm-test")
            .body(())
            .unwrap_or_else(|e| panic!("{e}"));
        let (resp, _) = client
            .send_request(req, true)
            .unwrap_or_else(|e| panic!("{e}"));
        let resp = resp.await.unwrap_or_else(|e| panic!("{path}: {e}"));
        let want = golden(golden_name);
        let want_status: u16 = String::from_utf8_lossy(&want[9..12]).parse().unwrap_or(0);
        assert_eq!(resp.status().as_u16(), want_status, "{path}");
        let mut body = resp.into_body();
        let mut got = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap_or_else(|e| panic!("{e}"));
            let _ = body.flow_control().release_capacity(chunk.len());
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, golden_body(golden_name), "{path} body");
    }
    drop(client);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), driver).await;

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    let http = of_dataset(&events, "rshoney.http");
    assert_eq!(http.len(), 2, "{http:?}");
    assert!(
        http.iter().all(|e| str_at(e, "/http/version") == Some("2")),
        "{http:?}"
    );
    let bases: Vec<_> = http
        .iter()
        .filter_map(|e| str_at(e, "/rshoney/response/basis"))
        .collect();
    assert_eq!(bases, ["exact", "degraded"]);
    // The HTTP/2 client fingerprint travels with the request.
    assert!(
        http.iter()
            .all(|e| str_at(e, "/rshoney/http/h2_fingerprint").is_some_and(|f| f.contains('|'))),
        "{http:?}"
    );
    farm.stop().await;
}

/// A `Basic` credential written with a tab after the scheme over HTTP/2: neither the engine
/// nor the profile reads it, and its password still goes in a credential event only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_basic_after_a_tab_is_a_credential() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let tls = tls_connect(farm.https_addr(), &[b"h2"]).await;
    let (client, conn) = h2::client::handshake(tls)
        .await
        .unwrap_or_else(|e| panic!("h2 handshake: {e}"));
    let driver = tokio::spawn(conn);
    let mut client = client.ready().await.unwrap_or_else(|e| panic!("{e}"));
    // "tab:Atk-H2-Tab"
    let basic = "dGFiOkF0ay1IMi1UYWI=";
    let req = http::Request::builder()
        .method("GET")
        .uri(format!("https://{HOST}/favicon.ico"))
        .header("authorization", format!("Basic\t{basic}"))
        .body(())
        .unwrap_or_else(|e| panic!("{e}"));
    let (resp, _) = client
        .send_request(req, true)
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = resp.await.unwrap_or_else(|e| panic!("{e}"));
    drop(client);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), driver).await;
    let events = farm.wait_summaries(1).await;
    farm.stop().await;
    let reporting = of_dataset(&events, "rshoney.credential")
        .iter()
        .filter(|c| c.to_string().contains("Atk-H2-Tab"))
        .count();
    assert_eq!(reporting, 1, "{events:?}");
    for e in of_dataset(&events, "rshoney.http") {
        let e = e.to_string();
        assert!(!e.contains(basic) && !e.contains("Atk-H2-Tab"), "{e}");
    }
}

/// Runs curl (blocking) and returns (exit code, stdout, stderr).
async fn curl(args: Vec<String>) -> Option<(i32, Vec<u8>, String)> {
    let bin = find_tool("curl")?;
    tokio::task::spawn_blocking(move || {
        let out = std::process::Command::new(bin).args(&args).output().ok()?;
        Some((
            out.status.code().unwrap_or(-1),
            out.stdout,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    })
    .await
    .ok()
    .flatten()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn curl_clear_and_tls_when_installed() {
    if find_tool("curl").is_none() {
        eprintln!("curl not installed: skipped");
        return;
    }
    let mut farm = Farm::start(FarmOpts::default()).await;
    let http = farm.http_addr();
    let (code, body, err) = curl(vec![
        "-sS".into(),
        // The farm is on loopback: a proxy of the environment is not to be asked for it.
        "--noproxy".into(),
        "*".into(),
        "--max-time".into(),
        "20".into(),
        "--http1.1".into(),
        "-H".into(),
        format!("Host: {HOST}"),
        format!("http://{http}/favicon.ico"),
    ])
    .await
    .unwrap_or_else(|| panic!("curl did not run"));
    assert_eq!(code, 0, "{err}");
    assert_eq!(body, golden_body("favicon.http"));

    let port = farm.https_addr().port();
    for version in ["--http1.1", "--http2"] {
        let (code, body, err) = curl(vec![
            "-sSk".into(),
            "--noproxy".into(),
            "*".into(),
            "--max-time".into(),
            "20".into(),
            version.into(),
            "--connect-to".into(),
            format!("{HOST}:443:127.0.0.1:{port}"),
            format!("https://{HOST}/favicon.ico"),
        ])
        .await
        .unwrap_or_else(|| panic!("curl did not run"));
        if code == 35 {
            // The local curl's TLS stack shares no version or suite with the persona.
            eprintln!("curl {version}: TLS handshake refused by the local TLS stack: {err}");
            continue;
        }
        assert_eq!(code, 0, "curl {version}: {err}");
        assert_eq!(body, golden_body("favicon.http"), "curl {version}");
    }
    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_state_spans_requests_and_sessions() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let addr = farm.http_addr();
    let fail = post_form("/api/login", "username=bob&password=wrong");
    // Three failures on one connection, two on another.
    let mut s = tokio::net::TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    use tokio::io::AsyncWriteExt;
    for _ in 0..3 {
        s.write_all(&fail).await.unwrap_or_else(|e| panic!("{e}"));
        let r = read_response(&mut s).await;
        assert!(
            r.starts_with(b"HTTP/1.1 401"),
            "{}",
            String::from_utf8_lossy(&r)
        );
    }
    drop(s);
    for _ in 0..2 {
        let r = http_once(addr, &fail).await;
        assert!(
            r.starts_with(b"HTTP/1.1 401"),
            "{}",
            String::from_utf8_lossy(&r)
        );
    }
    // The sixth attempt, from a new session, meets the lockout.
    let r = http_once(
        addr,
        &post_form("/api/login", "username=bob&password=wrong"),
    )
    .await;
    assert!(
        r.ends_with(br#"{"error":"locked","attempts":5}"#),
        "{}",
        String::from_utf8_lossy(&r)
    );

    let events = farm.wait_summaries(4).await;
    assert_events_valid(&events);
    let creds = of_dataset(&events, "rshoney.credential");
    assert_eq!(creds.len(), 6, "{creds:?}");
    for c in &creds {
        assert_eq!(str_at(c, "/user/name"), Some("bob"), "{c}");
        assert_eq!(
            str_at(c, "/rshoney/credential/result"),
            Some("rejected"),
            "{c}"
        );
        assert_eq!(
            str_at(c, "/rshoney/credential/service"),
            Some("http"),
            "{c}"
        );
    }
    let routes: Vec<_> = of_dataset(&events, "rshoney.http")
        .iter()
        .filter_map(|e| str_at(e, "/rshoney/response/route"))
        .collect();
    assert_eq!(routes.last(), Some(&"api-login-locked"), "{routes:?}");
    let sessions: std::collections::BTreeSet<_> = creds.iter().map(|c| session_of(c)).collect();
    assert_eq!(sessions.len(), 4);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honey_login_carries_into_the_next_session() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let addr = farm.http_addr();
    let body = "username=admin&password=correct-horse";
    let r = http_once(addr, &post_form("/api/login", body)).await;
    assert!(
        r.ends_with(br#"{"ok":true,"user":"admin","domain":""}"#),
        "{}",
        String::from_utf8_lossy(&r)
    );
    let r = http_once(addr, &get_request("/api/dashboard")).await;
    assert!(
        r.ends_with(b"<p>Welcome admin (state authenticated)</p>\n"),
        "{}",
        String::from_utf8_lossy(&r)
    );
    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    let creds = of_dataset(&events, "rshoney.credential");
    assert_eq!(creds.len(), 1, "{creds:?}");
    assert_eq!(
        str_at(creds[0], "/rshoney/credential/result"),
        Some("accepted")
    );
    assert_eq!(
        creds[0]
            .pointer("/rshoney/credential/honey_account")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    // The request body is stored by hash and the event references it.
    let login = of_dataset(&events, "rshoney.http")
        .into_iter()
        .find(|e| str_at(e, "/rshoney/response/route") == Some("api-login-ok"))
        .unwrap_or_else(|| panic!("no login event"));
    let sha =
        str_at(login, "/rshoney/capture/request_body_sha256").unwrap_or_else(|| panic!("{login}"));
    assert_eq!(farm.object(sha).as_deref(), Some(body.as_bytes()));
    // No secret in any non-credential event.
    for e in &events {
        if dataset(e) != "rshoney.credential" {
            assert!(!e.to_string().contains("correct-horse"), "{e}");
        }
    }
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn miss_degrades_and_vuln_is_annotated() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let addr = farm.http_addr();
    let got = http_once(addr, &get_request("/api/nope")).await;
    assert_eq!(got, golden("miss-api.http"));
    let r = http_once(
        addr,
        &get_request("/api/download?file=..%2f..%2fdata/config/users.db"),
    )
    .await;
    assert!(
        r.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&r)
    );

    let events = farm.wait_summaries(2).await;
    assert_events_valid(&events);
    let http = of_dataset(&events, "rshoney.http");
    let miss = http
        .iter()
        .find(|e| str_at(e, "/url/path") == Some("/api/nope"))
        .unwrap_or_else(|| panic!("{http:?}"));
    assert_eq!(str_at(miss, "/rshoney/response/basis"), Some("degraded"));
    assert!(
        miss.pointer("/rshoney/response/miss/reason").is_some(),
        "{miss}"
    );
    let vuln = http
        .iter()
        .find(|e| str_at(e, "/rshoney/response/route") == Some("traversal-trigger"))
        .unwrap_or_else(|| panic!("{http:?}"));
    assert_eq!(
        vuln.pointer("/rshoney/attribution/vuln"),
        Some(&serde_json::json!(["CVE-0000-00001"])),
        "{vuln}"
    );
    assert!(
        str_at(vuln, "/rshoney/attribution/stage").is_some(),
        "{vuln}"
    );
    assert_eq!(
        str_at(vuln, "/rshoney/response/annotations/vuln/pack"),
        Some("illustrative-traversal")
    );
    // The leaked store planted two honeytokens; events carry hashes, never values.
    let tokens = of_dataset(&events, "rshoney.honeytoken");
    assert_eq!(tokens.len(), 2, "{tokens:?}");
    let body = String::from_utf8_lossy(&r).into_owned();
    for t in &tokens {
        assert_eq!(str_at(t, "/rshoney/honeytoken/action"), Some("emitted"));
        let hash = str_at(t, "/rshoney/honeytoken/value_hash").unwrap_or_else(|| panic!("{t}"));
        assert_eq!(hash.len(), 64);
        assert_eq!(session_of(t), session_of(vuln));
    }
    assert!(body.contains("svc-backup:"), "{body}");
    farm.stop().await;
}

/// The honey password typed at the login form, in a query string and in a header never
/// reaches a published event or a log line at TRACE level.
#[tokio::test]
async fn the_honey_password_never_reaches_an_event_or_a_log_line() {
    let logs = TraceLogs::start();
    let mut farm = Farm::start(FarmOpts::default()).await;
    let addr = farm.http_addr();
    let r = http_once(
        addr,
        &post_form("/api/login", "username=admin&password=correct-horse"),
    )
    .await;
    assert!(
        r.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&r)
    );
    let _ = http_once(
        addr,
        &post_form("/api/login", "username=bob&password=xcorrect-horsex"),
    )
    .await;
    let request = format!(
        "GET /search?q=correct-horse&next=/admin HTTP/1.1\r\nHost: {HOST}\r\nX-Note: correct-horse\r\nUser-Agent: probe correct-horse\r\nConnection: close\r\n\r\n"
    );
    let _ = http_once(addr, request.as_bytes()).await;
    let _ = farm.wait_summaries(3).await;
    farm.stop().await;
    assert!(
        published_contains(&farm, "[redacted]"),
        "nothing was redacted"
    );
    assert_secrets_absent(&farm, &logs, &["correct-horse"]);
}

/// A password is cut where it was read (the authorization, a URL's user part, the field the
/// profile names). The same text anywhere else is what the client sent as something else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_presented_password_is_cut_where_it_was_read() {
    let mut farm = Farm::start(FarmOpts::default()).await;
    let addr = farm.http_addr();
    let body = "username=eve&password=Atk-Form-1";
    let form = format!(
        "POST /api/login?again=Atk-Form-1 HTTP/1.1\r\nHost: {HOST}\r\nReferer: http://{HOST}/?last=Atk-Form-1\r\nCookie: kept=Atk-Form-1; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = http_once(addr, form.as_bytes()).await;
    // "eve:Atk-Basic-2"
    let basic = "ZXZlOkF0ay1CYXNpYy0y";
    let request = format!(
        "GET http://eve:Atk%40Url-3@{HOST}/admin HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Basic {basic}\r\nConnection: close\r\n\r\n"
    );
    let _ = http_once(addr, request.as_bytes()).await;
    // A password that is also the command being sent: "root:id".
    let request = format!(
        "GET /sh.php?user=id&cmd=id HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Basic cm9vdDppZA==\r\nConnection: close\r\n\r\n"
    );
    let _ = http_once(addr, request.as_bytes()).await;
    // "CORP\\bob:Atk-Dom-4": the profile splits the domain off, the engine does not.
    let request = format!(
        "GET /admin HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: Basic Q09SUFxib2I6QXRrLURvbS00\r\nConnection: close\r\n\r\n"
    );
    let _ = http_once(addr, request.as_bytes()).await;
    let events = farm.wait_summaries(4).await;
    farm.stop().await;
    assert_events_valid(&events);
    let shown = of_dataset(&events, "rshoney.http");
    assert_eq!(shown.len(), 4, "{shown:?}");
    let of_path = |path: &str| {
        shown
            .iter()
            .map(|e| e.to_string())
            .find(|e| e.contains(path))
            .unwrap_or_else(|| panic!("no event for {path}: {shown:?}"))
    };
    let form = of_path("/api/login");
    for kept in [
        "again=Atk-Form-1",
        "last=Atk-Form-1",
        "kept=Atk-Form-1",
        "theme=dark",
    ] {
        assert!(form.contains(kept), "{kept}: {form}");
    }
    for e in &shown {
        let e = e.to_string();
        for secret in [
            basic,
            "Atk%40Url-3",
            "cm9vdDppZA==",
            "Q09SUFxib2I6QXRrLURvbS00",
        ] {
            assert!(!e.contains(secret), "{secret}: {e}");
        }
    }
    let command = of_path("/sh.php");
    assert!(command.contains("user=id&cmd=id"), "{command}");
    let credentials: Vec<String> = of_dataset(&events, "rshoney.credential")
        .iter()
        .map(|c| c.to_string())
        .collect();
    for password in ["Atk-Form-1", "Atk-Basic-2", "Atk@Url-3", "Atk-Dom-4"] {
        assert_eq!(
            credentials.iter().filter(|c| c.contains(password)).count(),
            1,
            "{password}: {credentials:?}"
        );
    }
}
