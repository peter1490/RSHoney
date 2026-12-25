//! `rsh api <operationId>`: listing, description, contract checks before any byte is sent,
//! secrets, downloads, paging.

use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::harness::{ALERT, DECOY, KEY, file_with, rsh};
use crate::server::{Reply, Server, json};

fn ok_server() -> Server {
    Server::start(|_| json(200, json!({"items": [], "next_cursor": null})))
}

#[test]
fn list_and_describe_need_no_server_or_key() {
    let o = crate::harness::bare().args(["api", "--list"]).run();
    o.expect(0);
    assert!(
        o.out.contains("listDecoys") && o.out.contains("createApproval"),
        "{}",
        o.out
    );
    let n_all = o.out.lines().count();
    let o = crate::harness::bare()
        .args(["api", "--list", "--module", "fleet"])
        .run();
    o.expect(0);
    assert!(o.out.contains("listDecoys"));
    assert!(!o.out.contains("listAlerts"));
    assert!(o.out.lines().count() < n_all);
    let o = crate::harness::bare()
        .args(["-o", "json", "api", "--list"])
        .run();
    o.expect(0);
    let _: Value = o.json();
    let o = crate::harness::bare()
        .args(["api", "--describe", "replaceDecoy"])
        .run();
    o.expect(0);
    assert!(
        o.out.contains("If-Match") && o.out.contains("PUT"),
        "{}",
        o.out
    );
    let o = crate::harness::bare().args(["api", "listDecoyz"]).run();
    o.expect(2);
    assert!(
        o.err.contains("listDecoys"),
        "suggests the close name: {}",
        o.err
    );
}

#[test]
fn a_valid_call_reaches_the_server_as_the_contract_says() {
    let s = ok_server();
    let o = rsh(&s.url())
        .args([
            "-o",
            "json",
            "api",
            "listAlerts",
            "--query",
            "limit=5",
            "--query",
            "q=severity:high",
            "--query",
            "sort=-first_seen",
        ])
        .run();
    o.expect(0);
    s.assert_valid();
    // The filter's field names are asked for first, then the list itself.
    let paths: Vec<String> = s.requests().iter().map(|r| r.path.clone()).collect();
    assert_eq!(paths, ["/api/v1/fields/listAlerts", "/api/v1/alerts"]);
    let r = &s.requests()[1];
    assert_eq!(r.query_value("limit"), Some("5"));
    assert_eq!(r.query_value("q"), Some("severity:high"));
    assert_eq!(o.json(), json!({"items": [], "next_cursor": null}));
}

#[test]
fn calls_outside_the_contract_send_nothing() {
    let s = ok_server();
    let dir = tempfile::tempdir().expect("dir");
    let bad_body = file_with(
        &dir,
        "b.json",
        br#"{"scope":"everything","reason":"x"}"#,
        0o600,
    );
    let extra = file_with(
        &dir,
        "e.json",
        br#"{"scope":"global","reason":"x","bogus":1}"#,
        0o600,
    );
    let not_json = file_with(&dir, "n.json", b"{scope", 0o600);
    let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<String>>();
    let id = format!("id={ALERT}");
    let auth = format!("Authorization=Bearer {KEY}");
    let (bad, ext, nj) = (
        format!("@{}", bad_body.display()),
        format!("@{}", extra.display()),
        format!("@{}", not_json.display()),
    );
    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            a(&["api", "listAlerts", "--query", "nope=1"]),
            "has no query parameter `nope`",
        ),
        (
            a(&["api", "listAlerts", "--query", "limit=0"]),
            "at least 1",
        ),
        (
            a(&["api", "listAlerts", "--query", "limit=501"]),
            "at most 500",
        ),
        (
            a(&["api", "listAlerts", "--query", "format=xml"]),
            "expected one of",
        ),
        (
            a(&["api", "getAlert"]),
            "missing required path parameter `id`",
        ),
        (
            a(&["api", "getAlert", "--path", "id=alr_NOT-AN-ID"]),
            "does not match the pattern",
        ),
        (
            a(&["api", "getAlert", "--path", &id, "--path", &id]),
            "given twice",
        ),
        (
            a(&["api", "getAlert", "--path", &id, "--path", "other=1"]),
            "has no path parameter `other`",
        ),
        (
            a(&["api", "acknowledgeAlert", "--path", &id, "--yes"]),
            "requires If-Match",
        ),
        (
            a(&["api", "getAlert", "--path", &id, "--header", &auth]),
            "never accepted on the command line",
        ),
        (
            a(&["api", "engageKillSwitch", "--yes"]),
            "requires a JSON body",
        ),
        (
            a(&["api", "engageKillSwitch", "--body", &bad, "--yes"]),
            "body: scope: expected one of",
        ),
        (
            a(&["api", "engageKillSwitch", "--body", &ext, "--yes"]),
            "unknown field `bogus`",
        ),
        (
            a(&["api", "engageKillSwitch", "--body", &nj, "--yes"]),
            "the body is not JSON",
        ),
        (
            a(&[
                "api",
                "engageKillSwitch",
                "--body",
                "{\"inline\":1}",
                "--yes",
            ]),
            "inline values are not accepted",
        ),
        (
            a(&["api", "getAlert", "--path", &id, "--body", "-"]),
            "takes no body",
        ),
        (
            a(&["api", "getAlert", "--path", &id, "--all"]),
            "not a paged list",
        ),
    ];
    for (args, why) in cases {
        let o = rsh(&s.url()).args(&args).stdin(b"{}").run();
        assert_eq!(o.code, 2, "{args:?} should be refused locally\n{}", o.err);
        assert!(
            o.err.contains(why),
            "{args:?}: expected `{why}` in\n{}",
            o.err
        );
        assert!(
            !o.err.contains("\\u{a}"),
            "error lines are printed as lines:\n{}",
            o.err
        );
        o.assert_no_key();
        assert!(s.requests().is_empty(), "{args:?} sent a request");
    }
}

#[test]
fn path_parameters_are_encoded_and_dot_segments_refused() {
    let s = ok_server();
    for v in ["..", ".", ""] {
        let o = rsh(&s.url())
            .args(["api", "getFarmNode", "--path", &format!("id={v}")])
            .run();
        o.expect(2);
    }
    assert!(s.requests().is_empty());
    let o = rsh(&s.url())
        .args(["api", "getFarmNode", "--path", "id=a/../b?c#d e"])
        .run();
    o.expect(0);
    let r = &s.requests()[0];
    assert_eq!(r.path, "/api/v1/farm-nodes/a%2F..%2Fb%3Fc%23d%20e");
}

#[test]
fn an_if_match_is_sent_quoted() {
    let s = Server::start(|_| json(200, json!({"id": ALERT})));
    rsh(&s.url())
        .args([
            "api",
            "acknowledgeAlert",
            "--path",
            &format!("id={ALERT}"),
            "--if-match",
            "abc123",
            "--yes",
        ])
        .run()
        .expect(0);
    assert_eq!(s.requests()[0].header("if-match"), Some("\"abc123\""));
    s.assert_valid();
}

#[test]
fn a_body_is_read_from_stdin_and_sent_verbatim() {
    let s = Server::start(|_| json(201, json!({"id": "kil_0aaaaaaaaaaaaaaaaaaaaaaaaa"})));
    let body = br#"{"scope":"decoy","target":"dcy_0aaaaaaaaaaaaaaaaaaaaaaaaa","reason":"drill"}"#;
    rsh(&s.url())
        .args(["api", "engageKillSwitch", "--body", "-", "--yes"])
        .stdin(body)
        .run()
        .expect(0);
    assert_eq!(s.requests()[0].body, body.to_vec());
    s.assert_valid();
}

fn secret_server() -> Server {
    Server::start(|_| {
        json(
            201,
            json!({"id": "key_0aaaaaaaaaaaaaaaaaaaaaaaaa", "secret": "SECRET-shown-once-123"}),
        )
    })
}

#[test]
fn secrets_need_reveal_or_out() {
    let s = secret_server();
    let body = br#"{"name":"ci","roles":["viewer"]}"#;
    let o = rsh(&s.url())
        .args(["api", "createApiKey", "--body", "-", "--yes"])
        .stdin(body)
        .run();
    o.expect(2);
    assert!(s.requests().is_empty());
    let o = rsh(&s.url())
        .args(["api", "createApiKey", "--body", "-", "--yes", "--reveal"])
        .stdin(body)
        .run();
    o.expect(0);
    assert!(o.out.contains("SECRET-shown-once-123"));
    assert!(!o.err.contains("SECRET-shown-once-123"));
    let dir = tempfile::tempdir().expect("dir");
    let out = dir.path().join("key.json");
    let o = rsh(&s.url())
        .args([
            "api",
            "createApiKey",
            "--body",
            "-",
            "--yes",
            "--out",
            &out.display().to_string(),
        ])
        .stdin(body)
        .run();
    o.expect(0);
    assert!(!o.all().contains("SECRET-shown-once-123"));
    let written = std::fs::read_to_string(&out).expect("written");
    assert!(written.contains("SECRET-shown-once-123"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    s.assert_valid();
}

fn object_server(body: &'static [u8], digest_of: &'static [u8]) -> Server {
    let d = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(digest_of));
    Server::start(move |_| {
        Reply::Bytes(
            200,
            "application/octet-stream".into(),
            body.to_vec(),
            vec![("Digest".into(), format!("sha-256={d}"))],
        )
    })
}

#[test]
fn downloads_go_to_the_named_file_and_are_verified() {
    let payload: &'static [u8] = b"MZ\x90\x00 not executed";
    let sha = hex::encode(Sha256::digest(payload));
    let dir = tempfile::tempdir().expect("dir");
    let out = dir.path().join("sample.bin");
    let s = object_server(payload, payload);
    let o = rsh(&s.url())
        .args([
            "api",
            "downloadObject",
            "--path",
            &format!("sha256={sha}"),
            "--out",
            &out.display().to_string(),
        ])
        .run();
    o.expect(0);
    assert!(o.err.contains(&sha), "{}", o.err);
    assert_eq!(std::fs::read(&out).expect("file"), payload);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "not executable, readable by the operator only");
    }
    s.assert_valid();

    // No overwrite without --force, and nothing is fetched.
    let o = rsh(&s.url())
        .args([
            "api",
            "downloadObject",
            "--path",
            &format!("sha256={sha}"),
            "--out",
            &out.display().to_string(),
        ])
        .run();
    o.expect(1);
    assert_eq!(s.requests().len(), 1);
    let o = rsh(&s.url())
        .args([
            "api",
            "downloadObject",
            "--path",
            &format!("sha256={sha}"),
            "--out",
            &out.display().to_string(),
            "--force",
        ])
        .run();
    o.expect(0);
    assert_eq!(std::fs::read(&out).expect("file"), payload);
}

#[test]
fn a_download_that_does_not_match_its_digest_is_discarded() {
    let payload: &'static [u8] = b"tampered";
    let dir = tempfile::tempdir().expect("dir");
    // The Digest header disagrees with the body.
    let s = object_server(payload, b"original");
    let sha = hex::encode(Sha256::digest(payload));
    let out = dir.path().join("a.bin");
    let o = rsh(&s.url())
        .args([
            "api",
            "downloadObject",
            "--path",
            &format!("sha256={sha}"),
            "--out",
            &out.display().to_string(),
        ])
        .run();
    o.expect(6);
    assert!(!out.exists());
    // The body disagrees with the digest the operator asked for.
    let s = object_server(payload, payload);
    let other = hex::encode(Sha256::digest(b"original"));
    let out = dir.path().join("b.bin");
    let o = rsh(&s.url())
        .args([
            "api",
            "downloadObject",
            "--path",
            &format!("sha256={other}"),
            "--out",
            &out.display().to_string(),
        ])
        .run();
    o.expect(6);
    assert!(!out.exists());
    let leftovers: Vec<_> = std::fs::read_dir(dir.path()).expect("dir").collect();
    assert!(leftovers.is_empty(), "partial files left: {leftovers:?}");
}

fn paged(total: usize, size: usize) -> (Server, Arc<Mutex<Vec<Option<String>>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let s = Server::start(move |r| {
        let start: usize = r
            .query_value("cursor")
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        s2.lock()
            .expect("seen")
            .push(r.query_value("cursor").map(str::to_owned));
        let end = (start + size).min(total);
        let items: Vec<Value> = (start..end)
            .map(|i| json!({"id": format!("dcy_0{:0>25}", i), "spec": {"name": format!("d{i}")}, "meta": {"etag": "\"x\""}}))
            .collect();
        let mut b = json!({"items": items});
        if end < total {
            b["next_cursor"] = json!(end.to_string());
        }
        json(200, b)
    });
    (s, seen)
}

#[test]
fn all_follows_the_cursor_to_the_end() {
    let (s, seen) = paged(7, 3);
    let o = rsh(&s.url())
        .args(["-o", "jsonl", "api", "listDecoys", "--all"])
        .run();
    o.expect(0);
    assert_eq!(o.out.lines().count(), 7);
    assert_eq!(
        *seen.lock().expect("seen"),
        vec![None, Some("3".into()), Some("6".into())]
    );
    s.assert_valid();
    let o = rsh(&s.url())
        .args(["-o", "json", "decoys", "ls", "--all"])
        .run();
    o.expect(0);
    assert_eq!(o.json()["items"].as_array().map(Vec::len), Some(7));
    let o = rsh(&s.url())
        .args(["-o", "jsonl", "decoys", "ls", "--all", "--max-items", "4"])
        .run();
    o.expect(0);
    assert_eq!(o.out.lines().count(), 4);
    let o = rsh(&s.url()).args(["decoys", "ls"]).run();
    o.expect(0);
    assert!(o.err.contains("--all"), "{}", o.err);
}

#[test]
fn a_repeating_cursor_stops_the_walk() {
    let s = Server::start(|_| {
        json(
            200,
            json!({"items": [{"id": DECOY}], "next_cursor": "same"}),
        )
    });
    let o = rsh(&s.url())
        .args(["-o", "jsonl", "api", "listDecoys", "--all"])
        .run();
    o.expect(6);
    assert!(s.requests().len() <= 3);
}

#[test]
fn exports_need_out() {
    let s =
        Server::start(|_| Reply::Bytes(200, "text/csv".into(), b"id\nses_1\n".to_vec(), vec![]));
    let o = rsh(&s.url())
        .args(["api", "searchSessions", "--query", "format=csv"])
        .run();
    o.expect(2);
    assert!(s.requests().is_empty());
    let dir = tempfile::tempdir().expect("dir");
    let out = dir.path().join("s.csv");
    let o = rsh(&s.url())
        .args([
            "sessions",
            "export",
            "--format",
            "csv",
            "--out",
            &out.display().to_string(),
        ])
        .run();
    o.expect(0);
    assert_eq!(std::fs::read(&out).expect("file"), b"id\nses_1\n");
    assert_eq!(s.requests()[0].query_value("format"), Some("csv"));
    s.assert_valid();
}

#[test]
fn event_streams_print_one_line_per_event_safely() {
    let body = "event: session\ndata: {\"id\":\"ses_1\",\"note\":\"\\u001b[2J\"}\n\n: keep-alive\n\nevent: session\r\ndata: raw \u{1b}]0;title\u{7} text\r\n\r\n";
    let s = Server::start(move |_| {
        Reply::Bytes(
            200,
            "text/event-stream".into(),
            body.as_bytes().to_vec(),
            vec![],
        )
    });
    let o = rsh(&s.url())
        .args([
            "-o",
            "jsonl",
            "api",
            "streamSessions",
            "--query",
            "q=decoy:x",
        ])
        .run();
    o.expect(0).assert_terminal_safe();
    let lines: Vec<Value> = o
        .out
        .lines()
        .map(|l| serde_json::from_str(l).expect("json line"))
        .collect();
    assert_eq!(lines.len(), 2, "{}", o.out);
    assert_eq!(lines[0]["event"], "session");
    assert_eq!(
        lines[1]["data"], "raw \u{1b}]0;title\u{7} text",
        "JSON keeps the exact text"
    );
    let o = rsh(&s.url()).args(["api", "streamSessions"]).run();
    o.expect(0).assert_terminal_safe();
    s.assert_valid();
}
