//! The safety rules: the key never leaks, changes are sent once, redirects are not followed,
//! cleartext is refused off loopback before any byte, hostile text cannot drive the terminal,
//! problem codes map to stable exit codes.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;

use crate::harness::{ALERT, KEY, bare, closed_port, file_with, rsh};
use crate::server::{Reply, Server, json, problem};

fn whoami_body() -> serde_json::Value {
    json!({"id": "usr_test", "kind": "user", "display_name": "Test", "roles": ["admin"],
           "permissions": [{"permission": "data.read", "mode": "direct"}], "grants": []})
}

const ENGAGE: [&str; 7] = [
    "kill-switch",
    "engage",
    "--scope",
    "global",
    "--reason",
    "drill",
    "--yes",
];

#[test]
fn the_key_is_sent_as_a_bearer_credential_and_never_printed() {
    let s = Server::start(|_| json(200, whoami_body()));
    let o = rsh(&s.url()).args(["whoami"]).run();
    o.expect(0).assert_no_key();
    let r = &s.requests()[0];
    assert_eq!(
        r.header("authorization"),
        Some(format!("Bearer {KEY}").as_str())
    );
    s.assert_valid();
}

#[test]
fn the_key_never_reaches_output_or_logs_whatever_happens() {
    let ok = Server::start(|_| json(200, whoami_body()));
    let refused = Server::start(|_| problem(401, "invalid_token"));
    let broken =
        Server::start(|_| Reply::Bytes(500, "text/html".into(), b"<h1>oops</h1>".to_vec(), vec![]));
    let garbage = Server::start(|_| {
        Reply::Bytes(200, "application/json".into(), b"{\"id\":".to_vec(), vec![])
    });
    let hang = Server::start(|_| Reply::Hang(Duration::from_secs(4)));
    let closed = format!("http://127.0.0.1:{}", closed_port());
    let runs: Vec<(String, Vec<&str>)> = vec![
        (ok.url(), vec!["whoami"]),
        (ok.url(), vec!["-o", "json", "whoami"]),
        (refused.url(), vec!["whoami"]),
        (refused.url(), vec!["-o", "json", "whoami"]),
        (broken.url(), vec!["whoami"]),
        (garbage.url(), vec!["whoami"]),
        (hang.url(), vec!["--timeout", "1", "whoami"]),
        (closed.clone(), vec!["whoami"]),
        (closed.clone(), vec!["api", "--describe", "whoAmI"]),
        (closed.clone(), vec!["--help"]),
        (closed.clone(), vec!["whoami", "--no-such-flag"]),
        ("http://198.51.100.7".into(), vec!["whoami"]),
    ];
    for (url, args) in runs {
        let o = rsh(&url)
            .var("RSH_LOG", "trace")
            .args(args.clone())
            .run_bin();
        o.assert_no_key();
        let o = rsh(&url).args(args).run();
        o.assert_no_key();
    }
}

#[test]
fn a_key_file_readable_by_others_is_refused_before_any_request() {
    let s = Server::start(|_| json(200, whoami_body()));
    let dir = tempfile::tempdir().expect("dir");
    let loose = file_with(&dir, "loose", format!("{KEY}\n").as_bytes(), 0o644);
    let o = rsh(&s.url())
        .unset("RSH_API_KEY")
        .args(["--api-key-file"])
        .path_arg(&loose)
        .args(["whoami"])
        .run();
    #[cfg(unix)]
    {
        o.expect(2);
        assert!(o.err.contains("chmod 600"), "{}", o.err);
        assert!(s.requests().is_empty());
    }
    o.assert_no_key();
    let tight = file_with(&dir, "tight", format!("{KEY}\n").as_bytes(), 0o600);
    let o = rsh(&s.url())
        .unset("RSH_API_KEY")
        .var("RSH_API_KEY_FILE", &tight.display().to_string())
        .args(["whoami"])
        .run();
    o.expect(0).assert_no_key();
    assert_eq!(
        s.requests()
            .last()
            .and_then(|r| r.header("authorization").map(str::to_owned)),
        Some(format!("Bearer {KEY}"))
    );
}

#[test]
fn two_credential_sources_are_ambiguous() {
    let dir = tempfile::tempdir().expect("dir");
    let f = file_with(&dir, "k", KEY.as_bytes(), 0o600);
    let s = Server::start(|_| json(200, whoami_body()));
    let o = rsh(&s.url())
        .var("RSH_API_KEY_FILE", &f.display().to_string())
        .args(["whoami"])
        .run();
    o.expect(2).assert_no_key();
    assert!(s.requests().is_empty());
}

#[test]
fn cleartext_off_loopback_is_refused_before_the_key_is_read_or_a_byte_sent() {
    // No key at all: the refusal names the URL, so the URL was checked first.
    for url in [
        "http://198.51.100.7:8443",
        "http://api.corp.example",
        "ftp://198.51.100.7",
        "https://user:pw@api.corp.example",
        "https://api.corp.example/?q=1",
    ] {
        let o = bare().var("RSH_API_URL", url).args(["whoami"]).run();
        o.expect(2);
        assert!(!o.err.contains("RSH_API_KEY"), "{url}: {}", o.err);
    }
    let o = bare()
        .args(["--url", "http://198.51.100.7", "whoami"])
        .run();
    o.expect(2);
    assert!(
        o.err.contains("http://") || o.err.contains("cleartext") || o.err.contains("loopback"),
        "{}",
        o.err
    );
}

#[test]
fn redirects_are_not_followed() {
    let target = Server::start(|_| json(200, whoami_body()));
    let location = format!("{}/api/v1/auth/whoami", target.url());
    let s = Server::start(move |_| {
        Reply::Bytes(
            307,
            "text/plain".into(),
            Vec::new(),
            vec![("Location".into(), location.clone())],
        )
    });
    let o = rsh(&s.url()).args(["whoami"]).run();
    o.expect(6).assert_no_key();
    assert_eq!(s.requests().len(), 1);
    assert!(target.requests().is_empty(), "the redirect was followed");
    let o = rsh(&s.url()).args(ENGAGE).run();
    o.expect(6);
    assert!(target.requests().is_empty());
}

fn engage_once(reply: impl Fn() -> Reply + Send + Sync + 'static, extra: &[&str], code: i32) {
    let s = Server::start(move |_| reply());
    let o = rsh(&s.url()).args(extra.iter().copied()).args(ENGAGE).run();
    o.expect(code).assert_no_key();
    assert_eq!(
        s.count_op("engageKillSwitch"),
        1,
        "the change was sent {} times",
        s.count_op("engageKillSwitch")
    );
    assert_eq!(s.requests().len(), 1);
    s.assert_valid();
}

#[test]
fn a_change_is_sent_once_whatever_the_failure() {
    let ra0 = || vec![("Retry-After".to_owned(), "0".to_owned())];
    engage_once(
        move || Reply::Problem(503, "unavailable".into(), ra0()),
        &[],
        3,
    );
    engage_once(
        || {
            Reply::Problem(
                429,
                "rate_limited".into(),
                vec![("Retry-After".into(), "0".into())],
            )
        },
        &[],
        3,
    );
    engage_once(|| Reply::Problem(502, "unavailable".into(), vec![]), &[], 3);
    engage_once(
        || Reply::Bytes(500, "text/plain".into(), b"down".to_vec(), vec![]),
        &[],
        6,
    );
    engage_once(
        || Reply::Bytes(504, "text/html".into(), b"<p>gateway</p>".to_vec(), vec![]),
        &[],
        6,
    );
    engage_once(|| Reply::Close, &[], 6);
    engage_once(
        || Reply::Hang(Duration::from_secs(4)),
        &["--timeout", "1"],
        6,
    );
    engage_once(
        || Reply::Raw(b"HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\n{\"id\"".to_vec()),
        &[],
        6,
    );
}

#[test]
fn reads_are_retried_on_unavailable_with_retry_after() {
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    let s = Server::start(move |_| {
        if n2.fetch_add(1, Ordering::SeqCst) < 2 {
            Reply::Problem(
                503,
                "unavailable".into(),
                vec![("Retry-After".into(), "0".into())],
            )
        } else {
            json(200, whoami_body())
        }
    });
    rsh(&s.url()).args(["whoami"]).run().expect(0);
    assert_eq!(s.requests().len(), 3);
    s.assert_valid();
}

#[test]
fn reads_give_up_when_the_server_asks_for_too_long_a_wait() {
    let s = Server::start(|_| {
        Reply::Problem(
            503,
            "unavailable".into(),
            vec![("Retry-After".into(), "3600".into())],
        )
    });
    let started = std::time::Instant::now();
    let o = rsh(&s.url()).args(["whoami"]).run();
    o.expect(3);
    assert!(started.elapsed() < Duration::from_secs(20));
    assert_eq!(s.requests().len(), 1);
}

#[test]
fn reads_are_not_retried_on_refusals() {
    let s = Server::start(|_| problem(404, "not_found"));
    rsh(&s.url()).args(["alerts", "get", ALERT]).run().expect(3);
    assert_eq!(s.requests().len(), 1);
}

#[test]
fn oversized_responses_are_refused() {
    let big = "x".repeat(2 * 1024 * 1024);
    let s = Server::start(move |_| {
        json(
            200,
            json!({"id": big, "kind": "user", "roles": [], "permissions": [], "grants": []}),
        )
    });
    let o = rsh(&s.url())
        .args(["--max-response-mib", "1", "whoami"])
        .run();
    o.expect(6);
    assert!(
        o.err.to_lowercase().contains("larg") || o.err.contains("limit"),
        "{}",
        o.err
    );
    assert!(o.out.len() < 1024);
}

const HOSTILE: &str =
    "pwn\u{1b}]0;owned\u{7}\u{1b}[2J\u{202e}gpj.exe\u{9b}31m\u{200f}\u{feff}\r\x08end";

/// Written by hand so the numbers reach the CLI exactly as typed (`1.50`, a u64 past i64).
fn hostile_alerts() -> Vec<u8> {
    let s = serde_json::to_string(HOSTILE).unwrap_or_default();
    format!(
        "{{\"items\":[{{\"id\":\"{ALERT}\",\"severity\":\"high\",\"status\":\"open\",\"title\":{s},\
         \"rule\":{s},\"first_seen\":\"2026-01-01T00:00:00Z\",\"n\":1.50,\"big\":12345678901234567890}}],\
         \"next_cursor\":null}}"
    )
    .into_bytes()
}

#[test]
fn hostile_text_is_escaped_in_tables_and_exact_in_json() {
    let s =
        Server::start(|_| Reply::Bytes(200, "application/json".into(), hostile_alerts(), vec![]));
    let o = rsh(&s.url()).args(["alerts", "ls"]).run();
    o.expect(0).assert_terminal_safe();
    assert!(o.out.contains("pwn"), "{}", o.out);
    assert!(o.out.contains("\\u{1b}"), "{}", o.out);

    for fmt in ["json", "jsonl"] {
        let o = rsh(&s.url()).args(["-o", fmt, "alerts", "ls"]).run();
        o.expect(0).assert_terminal_safe();
        let first = o.out.lines().next().unwrap_or("");
        let v: serde_json::Value =
            serde_json::from_str(if fmt == "json" { &o.out } else { first }).expect("json");
        let title = if fmt == "json" {
            &v["items"][0]["title"]
        } else {
            &v["title"]
        };
        assert_eq!(
            title.as_str(),
            Some(HOSTILE),
            "JSON must carry the exact text"
        );
    }
    // Numbers are passed through as received.
    let o = rsh(&s.url()).args(["-o", "json", "alerts", "ls"]).run();
    assert!(
        o.out.contains("1.50") && o.out.contains("12345678901234567890"),
        "{}",
        o.out
    );
}

#[test]
fn hostile_problem_documents_are_escaped() {
    let s = Server::start(|_| {
        Reply::Bytes(
            403,
            "application/problem+json".into(),
            serde_json::to_vec(&json!({"type": "about:blank", "title": HOSTILE, "status": 403, "code": "forbidden",
                "detail": HOSTILE, "errors": [{"field": HOSTILE, "message": HOSTILE}], "request_id": HOSTILE}))
            .unwrap_or_default(),
            vec![],
        )
    });
    for fmt in ["table", "json"] {
        let o = rsh(&s.url()).args(["-o", fmt, "whoami"]).run();
        o.expect(3).assert_terminal_safe();
    }
}

#[test]
fn problem_codes_map_to_exit_codes() {
    for (status, code, exit) in [
        (403, "forbidden", 3),
        (404, "not_found", 3),
        (422, "validation_failed", 3),
        (409, "approval_required", 4),
        (412, "precondition_failed", 5),
        (428, "precondition_required", 5),
        (401, "invalid_token", 3),
    ] {
        let s = Server::start(move |_| problem(status, code));
        let o = rsh(&s.url())
            .args([
                "decoys",
                "pause",
                crate::harness::DECOY,
                "--if-match",
                "\"abc\"",
                "--yes",
            ])
            .run();
        o.expect(exit);
        assert!(o.err.contains(code), "{code}: {}", o.err);
        let o = rsh(&s.url())
            .args([
                "-o",
                "json",
                "decoys",
                "pause",
                crate::harness::DECOY,
                "--if-match",
                "\"abc\"",
                "--yes",
            ])
            .run();
        o.expect(exit);
        let line: serde_json::Value =
            serde_json::from_str(o.err.trim()).expect("one JSON error line");
        assert_eq!(line["exit_code"], exit);
        assert_eq!(line["error"]["problem"]["code"], code);
        assert!(o.out.is_empty());
        s.assert_valid();
    }
}

#[test]
fn changes_need_confirmation_off_a_terminal() {
    let s = Server::start(|_| json(201, json!({"id": "kil_0aaaaaaaaaaaaaaaaaaaaaaaaa"})));
    let o = rsh(&s.url()).args(&ENGAGE[..6]).run();
    o.expect(2);
    assert!(o.err.contains("--yes"), "{}", o.err);
    assert!(s.requests().is_empty());
    let o = rsh(&s.url())
        .args(["api", "engageKillSwitch", "--body", "-"])
        .stdin(br#"{"scope":"global","reason":"x"}"#)
        .run();
    o.expect(2);
    assert!(s.requests().is_empty());
}

#[test]
fn the_cli_never_writes_files_it_was_not_asked_to() {
    // A download without --out is refused; nothing is fetched.
    let s = Server::start(|_| {
        Reply::Bytes(
            200,
            "application/octet-stream".into(),
            b"MZ\x90\x00".to_vec(),
            vec![],
        )
    });
    let sha = "a".repeat(64);
    let o = rsh(&s.url())
        .args(["api", "downloadObject", "--path", &format!("sha256={sha}")])
        .run();
    o.expect(2);
    assert!(s.requests().is_empty());
}

#[test]
fn a_refused_secret_file_is_named_for_what_it_holds() {
    let s = Server::start(|_| json(200, whoami_body()));
    let dir = tempfile::tempdir().expect("dir");
    let open = file_with(&dir, "open", b"Sup3r-hidden\n", 0o644);
    let empty = file_with(&dir, "empty", b"\n", 0o600);
    let long = file_with(&dir, "long", &[b'x'; 9000], 0o600);
    let binary = file_with(&dir, "binary", b"\xff\xfe", 0o600);
    let spec = file_with(&dir, "spec.json", br#"{"name":"edr","kind":"edr"}"#, 0o600);
    let sample = "a".repeat(64);
    let secret = |file: &std::path::Path| format!("token=@{}", file.display());
    for file in [&open, &empty, &long, &binary] {
        let password = rsh(&s.url())
            .args(["artifacts", "archive", &sample, "--reason", "r", "--yes"])
            .args(["--password-file"])
            .path_arg(file)
            .run();
        let integration = rsh(&s.url())
            .args(["admin", "integrations", "create", "--yes", "--spec"])
            .args([format!("@{}", spec.display())])
            .args(["--secret".to_owned(), secret(file)])
            .run();
        for (o, what) in [(password, "password file"), (integration, "secret file")] {
            let what_happened = format!("{}: {}", file.display(), o.err);
            #[cfg(unix)]
            assert_eq!(o.code, 2, "{what_happened}");
            assert!(o.err.contains(what), "{what_happened}");
            assert!(!o.err.contains("API key"), "{what_happened}");
            assert!(!o.err.contains("key file"), "{what_happened}");
            assert!(!o.all().contains("Sup3r"), "{what_happened}");
        }
    }
    assert!(
        s.requests().is_empty(),
        "a refused file still sent a request"
    );
}
