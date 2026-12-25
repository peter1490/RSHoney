//! Every command group that had no integration test: what each sends, checked against the
//! contract by the server, and what it prints. The answers are illustrative (only the members
//! the command reads), not captured from the API; `realapi.rs` runs the same commands against
//! the real router.

use serde_json::{Value, json};

use crate::harness::{DECOY, Outcome, file_with, rsh};
use crate::server::{Reply, Server, json as ok, problem};

pub const SESSION: &str = "ses_0aaaaaaaaaaaaaaaaaaaaaaaaa";
pub const ACTOR: &str = "act_0aaaaaaaaaaaaaaaaaaaaaaaaa";
pub const ACTOR2: &str = "act_0bbbbbbbbbbbbbbbbbbbbbbbbb";
pub const OPERATION: &str = "aop_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const SOURCE: &str = "session:ses_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const ROUTE: &str = "rte_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const WINDOW: &str = "mnt_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const REPORT: &str = "rpt_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const SCHEDULE: &str = "rsc_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const MISS: &str = "mis_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY_ID: &str = "key_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const GRANT: &str = "grt_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const INTEGRATION: &str = "int_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const DRAFT: &str = "rdr_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const SEARCH: &str = "svs_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Lower-case SHA-256 of `b`: downloads are checked against the digest they were asked by.
fn sha_of(b: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(b))
}

fn tagged(status: u16, body: Value, tag: &str) -> Reply {
    Reply::Json(status, body, vec![("ETag".into(), format!("\"{tag}\""))])
}

fn page(items: Vec<Value>) -> Reply {
    ok(200, json!({ "items": items, "next_cursor": null }))
}

/// A server that answers the operations of `replies` and 404 for the rest.
fn server(replies: impl Fn(&str) -> Option<Reply> + Send + Sync + 'static) -> Server {
    Server::start(move |r| replies(r.op()).unwrap_or_else(|| problem(404, "not_found")))
}

/// Runs a command that must succeed, then returns the output; every request conforms.
#[track_caller]
fn good(s: &Server, args: &[&str]) -> Outcome {
    let o = rsh(&s.url()).args(args.iter().copied()).run();
    o.expect(0);
    o.assert_no_key();
    o.assert_terminal_safe();
    s.assert_valid();
    o
}

fn ops(s: &Server) -> Vec<String> {
    s.requests().iter().map(|r| r.op().to_owned()).collect()
}

fn body_of(s: &Server, op: &str) -> Value {
    s.requests()
        .into_iter()
        .find(|r| r.op() == op)
        .unwrap_or_else(|| panic!("{op} was not sent: {:?}", ops(s)))
        .json()
}

fn if_match_of(s: &Server, op: &str) -> Option<String> {
    s.requests()
        .into_iter()
        .find(|r| r.op() == op)
        .and_then(|r| r.header("if-match").map(str::to_owned))
}

#[test]
fn custody_shows_the_chain_and_its_warnings() {
    let s = server(|op| {
        (op == "getSessionCustody").then(|| {
            ok(
                200,
                json!({"session": SESSION, "decoy_id": DECOY, "generated_at": "2026-05-01T10:00:00Z",
                    "recording": {"manifest_sha256": SHA, "held": true, "digest_verified": false,
                        "manifest_session_id": "ses_0ccccccccccccccccccccccccc",
                        "seal": {"status": "untrusted_key"},
                        "chain": {"previous_links": false},
                        "artifacts": [], "artifacts_truncated": true},
                    "audit": [], "audit_truncated": true}),
            )
        })
    });
    let o = good(&s, &["sessions", "custody", SESSION]);
    for warning in [
        "does not hash to its digest",
        "seal check: untrusted_key",
        "does not link back",
        "names another session",
        "more artifacts than shown",
        "more audit records exist",
    ] {
        assert!(o.all().contains(warning), "no `{warning}`:\n{}", o.all());
    }
    assert_eq!(ops(&s), ["getSessionCustody"]);
}

#[test]
fn lab_evidence_writes_only_a_verified_reference() {
    use base64::Engine;
    use sha2::Digest;
    let bytes = b"HTTP/1.1 200 OK\r\n\r\nreference";
    let digest = hex::encode(sha2::Sha256::digest(bytes));
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let reply = json!({"session": SESSION, "encoding": "base64", "references": [
        {"sha256": digest, "length": bytes.len(), "truncated": false, "data_b64": b64}]});
    let s = server(move |op| (op == "getSessionLabEvidence").then(|| ok(200, reply.clone())));

    // Metadata never carries the bytes to stdout.
    let o = rsh(&s.url())
        .args(["-o", "json", "sessions", "lab", SESSION])
        .run();
    o.expect(0);
    assert!(!o.out.contains(&b64), "bytes on stdout:\n{}", o.out);
    assert!(o.out.contains(&digest));

    let dir = tempfile::tempdir().expect("dir");
    let out = dir.path().join("ref.bin");
    let o = rsh(&s.url())
        .args(["sessions", "lab", SESSION, "--reference", &digest, "--out"])
        .path_arg(&out)
        .run();
    o.expect(0);
    assert_eq!(std::fs::read(&out).expect("written"), bytes);
    s.assert_valid();

    // Bytes that do not hash to the digest asked for are discarded.
    let wrong = json!({"session": SESSION, "encoding": "base64", "references": [
        {"sha256": SHA, "length": 3, "truncated": false, "data_b64": "eHl6"}]});
    let s = server(move |op| (op == "getSessionLabEvidence").then(|| ok(200, wrong.clone())));
    let out = dir.path().join("wrong.bin");
    let o = rsh(&s.url())
        .args(["sessions", "lab", SESSION, "--reference", SHA, "--out"])
        .path_arg(&out)
        .run();
    o.expect(6);
    assert!(!out.exists(), "a mismatching reference was kept");
}

#[test]
fn hunt_asks_for_one_subject_and_prints_the_query_text() {
    let s = server(|op| {
        (op == "buildHuntQuery").then(|| {
            ok(
                200,
                json!({"subject": {"kind": "session", "id": SESSION}, "title": "Hunt",
                    "from": "2026-04-01T00:00:00Z", "to": "2026-05-01T00:00:00Z",
                    "count": 1, "omitted": 0,
                    "indicators": {"sources": ["198.51.100.9"], "accounts": [],
                        "destination_addresses": [], "destination_domains": [], "hashes": [], "urls": []},
                    "kql": "source.ip : \"198.51.100.9\"", "lucene": "source.ip:\"198.51.100.9\"",
                    "values": "ip,198.51.100.9\n"}),
            )
        })
    });
    let o = good(&s, &["hunt", "--session", SESSION, "--print", "kql"]);
    assert!(o.out.contains("source.ip : \"198.51.100.9\""), "{}", o.out);
    let req = s.requests().remove(0);
    assert_eq!(req.query_value("session"), Some(SESSION));

    // Exactly one subject: nothing is sent otherwise.
    let s = server(|_| None);
    for args in [
        &["hunt"][..],
        &["hunt", "--session", SESSION, "--artifact", SHA][..],
    ] {
        let o = rsh(&s.url()).args(args.iter().copied()).run();
        o.expect(2);
    }
    assert!(s.requests().is_empty());
}

#[test]
fn share_destinations_and_a_share_read_the_artifact_tag_and_need_yes() {
    let s = server(|op| match op {
        "listShareDestinations" => Some(ok(
            200,
            json!({"connector_configured": true, "destinations": [
                {"id": "partner-a", "name": "Partner A", "kind": "taxii", "reference": "r",
                 "max_tlp": "amber", "allows_samples": false, "approved_at": "2026-01-01T00:00:00Z",
                 "approved_by": "admin"}]}),
        )),
        "getArtifact" => Some(tagged(200, json!({"sha256": SHA}), "art-3")),
        "shareArtifact" => Some(ok(202, json!({"destination": "partner-a"}))),
        _ => None,
    });
    let o = good(&s, &["artifacts", "destinations"]);
    assert!(o.out.contains("partner-a"), "{}", o.out);

    let share = [
        "artifacts",
        "share",
        SHA,
        "--destination",
        "partner-a",
        "--tlp",
        "green",
        "--reason",
        "sighting",
    ];
    let o = rsh(&s.url()).args(share).run();
    o.expect(2);
    assert_eq!(s.count_op("shareArtifact"), 0);

    good(&s, &[&share[..], &["--yes"]].concat());
    assert_eq!(
        if_match_of(&s, "shareArtifact").as_deref(),
        Some("\"art-3\"")
    );
    let body = body_of(&s, "shareArtifact");
    assert_eq!(body["destination"], "partner-a");
    assert_eq!(body["tlp"], "green");
    assert_eq!(body.get("include_sample"), None);
}

#[test]
fn actor_operations_list_show_and_undo() {
    let row = json!({"id": OPERATION, "status": "applied", "kind": "merge", "actor": ACTOR});
    let s = server(move |op| match op {
        "listActorOperations" => Some(page(vec![row.clone()])),
        "getClusterOperation" => Some(ok(200, row.clone())),
        "undoActorOperation" => Some(ok(
            202,
            json!({"id": "aop_0ccccccccccccccccccccccccc", "status": "pending", "kind": "undo"}),
        )),
        _ => None,
    });
    let o = good(&s, &["actors", "operations", ACTOR]);
    assert!(o.out.contains(OPERATION), "{}", o.out);
    good(&s, &["actors", "operation", OPERATION]);
    let o = rsh(&s.url())
        .args(["actors", "undo", OPERATION, "--reason", "wrong merge"])
        .run();
    o.expect(2);
    assert_eq!(
        s.count_op("undoActorOperation"),
        0,
        "no --yes off a terminal"
    );
    good(
        &s,
        &[
            "actors",
            "undo",
            OPERATION,
            "--reason",
            "wrong merge",
            "--yes",
        ],
    );
    assert_eq!(body_of(&s, "undoActorOperation")["reason"], "wrong merge");
}

#[test]
fn actors_are_listed_and_shown_with_what_split_and_pin_take() {
    let s = server(|op| match op {
        "listActors" => Some(ok(
            200,
            json!({"items": [{"id": ACTOR, "name": "crew", "status": "live", "source_count": 2,
                "sessions": 3, "addresses": ["203.0.113.5"], "review_required": false,
                "last_seen": "2026-05-01T00:00:00Z"}], "next_cursor": null}),
        )),
        "getActor" => Some(tagged(
            200,
            json!({"id": ACTOR, "status": "live", "source_count": 2, "sessions": 1,
                "addresses": ["203.0.113.5"], "revision": 4,
                "sources": [{"source": "203.0.113.5", "sessions": 1, "class": "commodity_bot",
                    "first_seen": "2026-05-01T00:00:00Z", "last_seen": "2026-05-01T00:00:00Z"}],
                "sources_truncated": true,
                "recent_sessions": [{"id": SESSION, "started_at": "2026-05-01T00:00:00Z",
                    "source_ip": "203.0.113.5", "protocol": "http", "vulns": []}],
                "notes": [{"at": "2026-05-02T00:00:00Z", "author": "usr_ana", "text": "a note",
                    "op": OPERATION}]}),
            "act-4",
        )),
        _ => None,
    });
    let o = good(&s, &["actors", "ls"]);
    assert!(o.out.contains("crew"), "{}", o.out);
    let o = good(&s, &["actors", "ls", "--include-retired"]);
    assert!(o.out.contains("crew"), "{}", o.out);
    let queries: Vec<String> = s
        .requests()
        .iter()
        .filter(|r| r.op() == "listActors")
        .map(|r| {
            r.query_value("include_retired")
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    assert_eq!(queries, ["", "true"]);

    let o = good(&s, &["actors", "get", ACTOR]);
    for wanted in [SESSION, "commodity_bot", "a note", "203.0.113.5", "usr_ana"] {
        assert!(o.out.contains(wanted), "{wanted}: {}", o.out);
    }
    assert!(o.err.contains("truncated"), "{}", o.err);
    assert!(o.err.contains("actors split --help"), "{}", o.err);
    // The answer as received in JSON.
    let o = good(&s, &["-o", "json", "actors", "get", ACTOR]);
    assert_eq!(o.json()["recent_sessions"][0]["id"], SESSION);
}

/// What `actors split` and `pin` take is what the clustering engine groups by: a session id or
/// an address, never the `ip:` or `ssh:` forms the deployed API would turn into unknown sources
/// (`realapi.rs` checks the mapping).
#[test]
fn the_help_of_split_and_pin_names_the_forms_the_engine_knows() {
    for command in ["split", "pin"] {
        let o = rsh("http://127.0.0.1:1")
            .args(["actors", command, "--help"])
            .run();
        o.expect(0);
        assert!(o.out.contains("ses_"), "{command}: {}", o.out);
        assert!(o.out.contains("session:ses_"), "{command}: {}", o.out);
        assert!(o.out.contains("source:203.0.113.5"), "{command}: {}", o.out);
        assert!(!o.out.contains("ip:203"), "{command}: {}", o.out);
        assert!(!o.out.contains("ssh:"), "{command}: {}", o.out);
        assert!(o.out.contains("actors get"), "{command}: {}", o.out);
    }
}

#[test]
fn actor_merge_split_pin_and_annotate_send_the_actor_tag() {
    let s = server(|op| match op {
        "getActor" => Some(tagged(200, json!({"id": ACTOR}), "act-7")),
        "mergeActors" | "splitActor" | "pinActorSources" => Some(ok(
            202,
            json!({"id": OPERATION, "status": "pending", "kind": "merge"}),
        )),
        "updateActor" => Some(tagged(200, json!({"id": ACTOR, "name": "crew"}), "act-8")),
        _ => None,
    });
    let o = good(
        &s,
        &[
            "actors",
            "merge",
            ACTOR,
            "--with",
            ACTOR2,
            "--reason",
            "same tooling",
            "--yes",
        ],
    );
    assert!(
        o.all()
            .contains(&format!("rsh actors operation {OPERATION}")),
        "{}",
        o.all()
    );
    assert_eq!(if_match_of(&s, "mergeActors").as_deref(), Some("\"act-7\""));
    assert_eq!(
        body_of(&s, "mergeActors"),
        json!({"actors": [ACTOR2], "reason": "same tooling"})
    );

    good(
        &s,
        &[
            "actors",
            "split",
            ACTOR,
            "--source",
            SOURCE,
            "--reason",
            "other tool",
            "--name",
            "other",
            "--yes",
        ],
    );
    assert_eq!(
        body_of(&s, "splitActor"),
        json!({"sources": [SOURCE], "reason": "other tool", "name": "other"})
    );

    good(
        &s,
        &[
            "actors",
            "pin",
            ACTOR,
            "--a",
            SOURCE,
            "--b",
            "203.0.113.6",
            "--mode",
            "apart",
            "--reason",
            "r",
            "--yes",
        ],
    );
    assert_eq!(
        body_of(&s, "pinActorSources"),
        json!({"a": SOURCE, "b": "203.0.113.6", "mode": "apart", "reason": "r"})
    );

    good(
        &s,
        &[
            "actors", "annotate", ACTOR, "--name", "crew", "--reason", "r", "--yes",
        ],
    );
    assert_eq!(
        body_of(&s, "updateActor"),
        json!({"name": "crew", "reason": "r"})
    );

    // Refused locally: nothing to annotate, and no confirmation without --yes.
    let before = s.requests().len();
    rsh(&s.url())
        .args(["actors", "annotate", ACTOR, "--reason", "r", "--yes"])
        .run()
        .expect(2);
    rsh(&s.url())
        .args(["actors", "merge", ACTOR, "--with", ACTOR2, "--reason", "r"])
        .run()
        .expect(2);
    assert_eq!(s.requests().len(), before);
}

fn route_view(tag: &str) -> Value {
    json!({"id": ROUTE, "spec": {"id": ROUTE, "name": "soc", "channel": "chat", "min_severity": "high"},
        "meta": {"etag": format!("\"{tag}\""), "revision": 1}, "enforced": false})
}

#[test]
fn routes_are_listed_created_replaced_rate_limited_and_deleted() {
    let s = server(|op| match op {
        "listNotificationRoutes" => Some(page(vec![route_view("r1")])),
        "getNotificationRoute" => Some(tagged(200, route_view("r1"), "r1")),
        "createNotificationRoute" => Some(tagged(201, route_view("r1"), "r1")),
        "replaceNotificationRoute" => Some(tagged(200, route_view("r2"), "r2")),
        "deleteNotificationRoute" => Some(Reply::Bytes(
            204,
            "text/plain".into(),
            Vec::new(),
            Vec::new(),
        )),
        _ => None,
    });
    let dir = tempfile::tempdir().expect("dir");
    let spec = file_with(
        &dir,
        "route.json",
        br#"{"name": "soc", "channel": "chat", "min_severity": "high"}"#,
        0o600,
    );
    let spec = format!("@{}", spec.display());
    good(&s, &["routes", "ls"]);
    let o = good(&s, &["routes", "get", ROUTE]);
    assert!(says_not_enforced(&o), "{}", o.out);
    good(&s, &["routes", "create", "--spec", &spec, "--yes"]);
    good(&s, &["routes", "replace", ROUTE, "--spec", &spec, "--yes"]);
    good(
        &s,
        &[
            "routes",
            "rate-limit",
            ROUTE,
            "--max",
            "5",
            "--per",
            "10m",
            "--yes",
        ],
    );
    good(
        &s,
        &[
            "routes",
            "digest",
            ROUTE,
            "--every",
            "1h",
            "--max-items",
            "20",
            "--yes",
        ],
    );
    good(&s, &["routes", "delete", ROUTE, "--yes"]);
    let limited = s
        .requests()
        .into_iter()
        .filter(|r| r.op() == "replaceNotificationRoute")
        .map(|r| (r.header("if-match").map(str::to_owned), r.json()))
        .collect::<Vec<_>>();
    assert_eq!(limited.len(), 3);
    assert!(limited.iter().all(|(t, _)| t.as_deref() == Some("\"r1\"")));
    assert_eq!(limited[1].1["rate_limit"], json!({"max": 5, "per": "10m"}));
    assert_eq!(
        limited[2].1["digest"],
        json!({"every": "1h", "max_items": 20})
    );
    assert_eq!(
        if_match_of(&s, "deleteNotificationRoute").as_deref(),
        Some("\"r1\"")
    );
}

fn window_view() -> Value {
    json!({"id": WINDOW, "spec": {"id": WINDOW, "reason": "patching", "start": "2026-05-01T00:00:00Z",
        "end": "2026-05-01T04:00:00Z"}, "meta": {"etag": "\"w1\""}, "enforced": false})
}

/// A member of a view that the embedded contract does not know yet: a record the running engines
/// do not act on must not look like one they do.
fn says_not_enforced(o: &Outcome) -> bool {
    o.out
        .lines()
        .any(|l| l.split_whitespace().collect::<Vec<_>>() == ["enforced", "false"])
}

#[test]
fn maintenance_windows_take_options_or_a_specification() {
    let s = server(|op| match op {
        "listMaintenanceWindows" => Some(page(vec![window_view()])),
        "getMaintenanceWindow" => Some(tagged(200, window_view(), "w1")),
        "createMaintenanceWindow" => Some(tagged(201, window_view(), "w1")),
        "replaceMaintenanceWindow" => Some(tagged(200, window_view(), "w2")),
        "deleteMaintenanceWindow" => Some(Reply::Bytes(
            204,
            "text/plain".into(),
            Vec::new(),
            Vec::new(),
        )),
        _ => None,
    });
    good(&s, &["maintenance", "ls"]);
    let o = good(&s, &["maintenance", "get", WINDOW]);
    assert!(says_not_enforced(&o), "{}", o.out);
    good(
        &s,
        &[
            "maintenance",
            "create",
            "--reason",
            "patching",
            "--start",
            "2026-05-01T00:00:00Z",
            "--end",
            "2026-06-01T00:00:00Z",
            "--decoy",
            DECOY,
            "--at",
            "22:00",
            "--duration",
            "3h",
            "--weekday",
            "sunday",
            "--nth",
            "-1",
            "--utc-offset",
            "+02:00",
            "--yes",
        ],
    );
    let body = body_of(&s, "createMaintenanceWindow");
    assert_eq!(body["decoys"], json!([DECOY]));
    assert_eq!(body["calendar"]["nth"], json!([-1]));
    assert_eq!(body["calendar"]["utc_offset"], "+02:00");
    let dir = tempfile::tempdir().expect("dir");
    let spec = file_with(
        &dir,
        "w.json",
        br#"{"reason": "x", "start": "2026-05-01T00:00:00Z", "end": "2026-05-01T01:00:00Z"}"#,
        0o600,
    );
    good(
        &s,
        &[
            "maintenance",
            "replace",
            WINDOW,
            "--spec",
            &format!("@{}", spec.display()),
            "--yes",
        ],
    );
    good(&s, &["maintenance", "delete", WINDOW, "--yes"]);
    assert_eq!(
        if_match_of(&s, "replaceMaintenanceWindow").as_deref(),
        Some("\"w1\"")
    );
}

fn schedule_row() -> Value {
    json!({"id": SCHEDULE, "name": "weekly", "kind": "weekly_soc_digest", "cadence": "weekly",
        "hour_utc": 7, "weekday": "monday", "recipients": ["soc@example.test"], "enabled": true,
        "format": "html", "etag": "\"s1\"", "created_by": "ana", "next_run_at": "2026-05-04T07:00:00Z"})
}

#[test]
fn reports_are_requested_downloaded_and_scheduled() {
    let s = server(|op| match op {
        "listReports" => Some(page(vec![json!({"id": REPORT, "status": "ready"})])),
        "getReport" => Some(ok(
            200,
            json!({"id": REPORT, "kind": "weekly_soc_digest", "format": "html",
            "status": {"state": "ready", "output": {"sha256": sha_of(b"abc"), "media_type": "text/html"}}}),
        )),
        "createReport" => Some(ok(202, json!({"id": REPORT, "status": "queued"}))),
        "downloadObject" => Some(Reply::Bytes(
            200,
            "text/html".into(),
            b"abc".to_vec(),
            Vec::new(),
        )),
        "listReportSchedules" => Some(page(vec![schedule_row()])),
        "createReportSchedule" => Some(tagged(201, schedule_row(), "s1")),
        "replaceReportSchedule" => Some(tagged(200, schedule_row(), "s2")),
        "deleteReportSchedule" => Some(Reply::Bytes(
            204,
            "text/plain".into(),
            Vec::new(),
            Vec::new(),
        )),
        _ => None,
    });
    good(&s, &["reports", "ls"]);
    good(&s, &["reports", "get", REPORT]);
    good(
        &s,
        &[
            "reports",
            "create",
            "--kind",
            "weekly_soc_digest",
            "--format",
            "html",
            "--yes",
        ],
    );
    let dir = tempfile::tempdir().expect("dir");
    let out = dir.path().join("r.html");
    rsh(&s.url())
        .args(["reports", "download", REPORT, "--out"])
        .path_arg(&out)
        .run()
        .expect(0);
    assert_eq!(std::fs::read(&out).expect("report"), b"abc");
    good(&s, &["reports", "schedules"]);
    good(
        &s,
        &[
            "reports",
            "schedule",
            "--name",
            "weekly",
            "--kind",
            "weekly_soc_digest",
            "--cadence",
            "weekly",
            "--hour",
            "7",
            "--weekday",
            "monday",
            "--recipient",
            "soc@example.test",
            "--yes",
        ],
    );

    good(&s, &["reports", "schedule-pause", SCHEDULE, "--yes"]);
    let body = body_of(&s, "replaceReportSchedule");
    assert_eq!(body["enabled"], false);
    assert_eq!(body["recipients"], json!(["soc@example.test"]));
    for server_only in ["id", "etag", "created_by", "next_run_at"] {
        assert_eq!(body.get(server_only), None, "{server_only} sent back");
    }
    assert_eq!(
        if_match_of(&s, "replaceReportSchedule").as_deref(),
        Some("\"s1\"")
    );
    good(&s, &["reports", "schedule-delete", SCHEDULE, "--yes"]);
    assert_eq!(
        if_match_of(&s, "deleteReportSchedule").as_deref(),
        Some("\"s1\"")
    );

    // A schedule that is not listed is a local error: nothing is changed.
    let o = rsh(&s.url())
        .args([
            "reports",
            "schedule-resume",
            "rsc_0ccccccccccccccccccccccccc",
            "--yes",
        ])
        .run();
    o.expect(1);
    assert_eq!(s.count_op("replaceReportSchedule"), 1);
}

#[test]
fn misses_are_listed_replayed_and_closed_with_the_row_tag() {
    let row = json!({"id": MISS, "status": "open", "etag": "\"m4\""});
    let s = server(move |op| match op {
        "listMisses" => Some(page(vec![row.clone()])),
        "replayMiss" => Some(ok(202, json!({"id": "lrp_0aaaaaaaaaaaaaaaaaaaaaaaaa"}))),
        "closeMiss" => Some(ok(200, json!({"id": MISS, "status": "closed"}))),
        _ => None,
    });
    good(&s, &["misses", "ls"]);
    good(&s, &["misses", "replay", MISS]);
    good(
        &s,
        &[
            "misses",
            "close",
            MISS,
            "--resolution",
            "not_reproducible",
            "--note",
            "n",
            "--yes",
        ],
    );
    assert_eq!(if_match_of(&s, "closeMiss").as_deref(), Some("\"m4\""));
    assert_eq!(body_of(&s, "closeMiss")["resolution"], "not_reproducible");
}

#[test]
fn quarantines_and_roll_up_rebuilds() {
    let s = server(|op| match op {
        "listQuarantines" => Some(ok(
            200,
            json!({"codes": [{"code": "schema", "count": 2}], "items": [
                {"code": "schema", "stage": "decode", "detail": "\u{1b}[31mred", "payload_len": 9,
                 "payload_sha256": SHA, "quarantined_at": "2026-05-01T00:00:00Z"}]}),
        )),
        "rebuildRollups" => Some(ok(
            200,
            json!({"days": 2, "from": "2026-04-01T00:00:00Z",
            "to": "2026-04-02T23:00:00Z", "completed_at": "2026-05-01T00:00:00Z", "requested_by": "a"}),
        )),
        _ => None,
    });
    let o = good(
        &s,
        &["admin", "quarantines", "--code", "schema", "--limit", "5"],
    );
    assert!(o.out.contains("schema"), "{}", o.out);
    let rebuild = [
        "admin",
        "rebuild-rollups",
        "--from",
        "2026-04-01T00:00:00Z",
        "--to",
        "2026-04-02T23:00:00Z",
        "--reason",
        "redelivery",
    ];
    rsh(&s.url()).args(rebuild).run().expect(2);
    assert_eq!(s.count_op("rebuildRollups"), 0);
    good(&s, &[&rebuild[..], &["--yes"]].concat());
    assert_eq!(body_of(&s, "rebuildRollups")["reason"], "redelivery");
}

fn key_view() -> Value {
    json!({"id": KEY_ID, "name": "ci", "owner": "user:ana", "roles": ["viewer"], "state": "active"})
}

#[test]
fn an_api_key_token_goes_to_a_private_file_or_to_stdout_on_request() {
    let token = "rshk_NEWTOKEN_0123456789abcdef";
    let created = json!({"id": KEY_ID, "name": "ci", "roles": ["viewer"], "token": token});
    let s = server(move |op| match op {
        "listApiKeys" => Some(page(vec![key_view()])),
        "getApiKey" => Some(tagged(200, key_view(), "k1")),
        "createApiKey" => Some(tagged(201, created.clone(), "k1")),
        "revokeApiKey" => Some(Reply::Bytes(
            204,
            "text/plain".into(),
            Vec::new(),
            Vec::new(),
        )),
        _ => None,
    });
    good(&s, &["admin", "api-keys", "ls"]);
    good(&s, &["admin", "api-keys", "get", KEY_ID]);
    let create = [
        "admin", "api-keys", "create", "--name", "ci", "--role", "viewer", "--yes",
    ];
    rsh(&s.url()).args(create).run().expect(2);
    assert_eq!(s.count_op("createApiKey"), 0, "a token with nowhere to go");

    let dir = tempfile::tempdir().expect("dir");
    let out = dir.path().join("ci.key");
    let o = rsh(&s.url())
        .args(create)
        .args(["--out"])
        .path_arg(&out)
        .run();
    o.expect(0);
    assert!(!o.all().contains(token), "token printed:\n{}", o.all());
    assert_eq!(
        std::fs::read_to_string(&out).expect("key"),
        format!("{token}\n")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // The file is ready to be used as a key file, and an existing file is not overwritten.
    rsh(&s.url())
        .unset("RSH_API_KEY")
        .var("RSH_API_KEY_FILE", &out.display().to_string())
        .args(["admin", "api-keys", "ls"])
        .run()
        .expect(0);
    let before = s.count_op("createApiKey");
    rsh(&s.url())
        .args(create)
        .args(["--out"])
        .path_arg(&out)
        .run()
        .expect(1);
    assert_eq!(
        s.count_op("createApiKey"),
        before,
        "no token made for an unwritable path"
    );

    let o = rsh(&s.url()).args(create).args(["--reveal"]).run();
    o.expect(0);
    assert!(o.out.contains(token));
    assert_eq!(
        body_of(&s, "createApiKey"),
        json!({"name": "ci", "roles": ["viewer"]})
    );
    good(&s, &["admin", "api-keys", "revoke", KEY_ID, "--yes"]);
    assert_eq!(if_match_of(&s, "revokeApiKey").as_deref(), Some("\"k1\""));
    s.assert_valid();
}

#[test]
fn grants_are_created_and_revoked() {
    let view = json!({"id": GRANT, "principal": "user:ana", "permission": "credentials.cleartext",
        "state": "active", "reason": "case"});
    let s = server(move |op| match op {
        "listGrants" => Some(page(vec![view.clone()])),
        "getGrant" => Some(tagged(200, view.clone(), "g1")),
        "createGrant" => Some(tagged(201, view.clone(), "g1")),
        "revokeGrant" => Some(Reply::Bytes(
            204,
            "text/plain".into(),
            Vec::new(),
            Vec::new(),
        )),
        _ => None,
    });
    good(&s, &["admin", "grants", "ls"]);
    good(&s, &["admin", "grants", "get", GRANT]);
    good(
        &s,
        &[
            "admin",
            "grants",
            "create",
            "--principal",
            "user:ana",
            "--permission",
            "credentials.cleartext",
            "--reason",
            "case 7",
            "--expires-at",
            "2026-06-01T00:00:00Z",
            "--yes",
        ],
    );
    assert_eq!(
        body_of(&s, "createGrant")["permission"],
        "credentials.cleartext"
    );
    good(&s, &["admin", "grants", "revoke", GRANT, "--yes"]);
    assert_eq!(if_match_of(&s, "revokeGrant").as_deref(), Some("\"g1\""));
}

#[test]
fn integration_secrets_come_from_files_or_stdin_and_are_never_printed() {
    let view = json!({"id": INTEGRATION, "name": "edr", "kind": "edr", "secrets": ["token"]});
    let s = server(move |op| match op {
        "listIntegrations" => Some(page(vec![view.clone()])),
        "getIntegration" => Some(tagged(200, view.clone(), "i1")),
        "createIntegration" => Some(tagged(201, view.clone(), "i1")),
        "replaceIntegration" => Some(tagged(200, view.clone(), "i2")),
        "deleteIntegration" => Some(Reply::Bytes(
            204,
            "text/plain".into(),
            Vec::new(),
            Vec::new(),
        )),
        _ => None,
    });
    let dir = tempfile::tempdir().expect("dir");
    let spec = file_with(
        &dir,
        "edr.json",
        br#"{"name": "edr", "kind": "edr", "endpoint": "https://edr.example.test"}"#,
        0o600,
    );
    let spec = format!("@{}", spec.display());
    let secret = file_with(&dir, "token", b"SECRET-CANARY-7\n", 0o600);
    let secret = format!("token=@{}", secret.display());
    good(&s, &["admin", "integrations", "ls"]);
    good(&s, &["admin", "integrations", "get", INTEGRATION]);
    let o = rsh(&s.url())
        .args([
            "admin",
            "integrations",
            "create",
            "--spec",
            &spec,
            "--secret",
            &secret,
        ])
        .args(["--secret", "extra=-", "--yes"])
        .stdin(b"SECRET-CANARY-stdin\n")
        .run();
    o.expect(0);
    assert!(!o.all().contains("SECRET-CANARY"), "{}", o.all());
    assert_eq!(
        body_of(&s, "createIntegration")["secrets"],
        json!({"token": "SECRET-CANARY-7", "extra": "SECRET-CANARY-stdin"})
    );
    good(
        &s,
        &[
            "admin",
            "integrations",
            "replace",
            INTEGRATION,
            "--spec",
            &spec,
            "--remove-secret",
            "extra",
            "--yes",
        ],
    );
    assert_eq!(
        body_of(&s, "replaceIntegration")["secrets"],
        json!({"extra": null})
    );
    assert_eq!(
        if_match_of(&s, "replaceIntegration").as_deref(),
        Some("\"i1\"")
    );
    good(
        &s,
        &["admin", "integrations", "delete", INTEGRATION, "--yes"],
    );
    s.assert_valid();

    // A secret on the command line, a readable-by-others file and two readers of stdin are
    // refused before anything is sent.
    let loose = file_with(&dir, "loose", b"x", 0o644);
    let before = s.requests().len();
    for bad in [vec!["--secret", "token=hunter2"], vec!["--secret", "token"]] {
        let o = rsh(&s.url())
            .args(["admin", "integrations", "create", "--spec", &spec, "--yes"])
            .args(bad)
            .run();
        o.expect(2);
        assert!(!o.all().contains("hunter2"), "{}", o.all());
    }
    let o = rsh(&s.url())
        .args([
            "admin",
            "integrations",
            "create",
            "--spec",
            &spec,
            "--yes",
            "--secret",
        ])
        .args([format!("token=@{}", loose.display())])
        .run();
    o.expect(2);
    rsh(&s.url())
        .args([
            "admin",
            "integrations",
            "create",
            "--spec",
            "-",
            "--secret",
            "a=-",
            "--yes",
        ])
        .stdin(b"{}")
        .run()
        .expect(2);
    assert_eq!(s.requests().len(), before);
}

fn retention_view() -> Value {
    json!({"settings": {"audit_min_days": 395, "captures_days": 30, "credentials_days": 90,
        "downsample_lag_hours": 24, "events_hot_days": 30, "events_total_days": 365,
        "source_rollup_days": 365, "staging_days": 7},
        "floors": {"audit_min_days": 395}, "revision": 1, "enforced": true, "etag": "\"ret-1\""})
}

#[test]
fn retention_shows_previews_and_sets_only_what_is_given() {
    let s = server(|op| match op {
        "getRetention" => Some(tagged(200, retention_view(), "ret-1")),
        "previewRetention" => Some(ok(
            200,
            json!({"would_delete": {"captures": 4, "events": 100,
            "credential_records": 2, "more": false}, "not_covered": []}),
        )),
        "replaceRetention" => Some(tagged(200, retention_view(), "ret-2")),
        _ => None,
    });
    let o = good(&s, &["admin", "retention", "show"]);
    assert!(o.out.contains("captures_days"), "{}", o.out);
    let o = good(
        &s,
        &["admin", "retention", "preview", "--captures-days", "7"],
    );
    assert!(o.out.contains("4 capture(s)"), "{}", o.out);

    let o = rsh(&s.url())
        .args(["admin", "retention", "set", "--captures-days", "7"])
        .run();
    o.expect(2);
    assert!(
        o.err.contains("4 capture(s)") && o.err.contains("captures_days 30 -> 7"),
        "{}",
        o.err
    );
    assert_eq!(s.count_op("replaceRetention"), 0);

    good(
        &s,
        &["admin", "retention", "set", "--captures-days", "7", "--yes"],
    );
    let body = body_of(&s, "replaceRetention");
    assert_eq!(body["captures_days"], 7);
    assert_eq!(body["events_total_days"], 365);
    assert_eq!(
        if_match_of(&s, "replaceRetention").as_deref(),
        Some("\"ret-1\"")
    );

    let o = good(
        &s,
        &[
            "admin",
            "retention",
            "set",
            "--captures-days",
            "30",
            "--yes",
        ],
    );
    assert!(o.all().contains("no change"), "{}", o.all());
    assert_eq!(s.count_op("replaceRetention"), 1);
}

fn draft_view() -> Value {
    json!({"id": DRAFT, "name": "r", "format": "sigma", "status": "draft",
        "rendered": "title: r\ndetection: {}\n", "etag": "\"d1\""})
}

#[test]
fn rule_drafts_are_written_tested_and_exported() {
    let s = server(|op| match op {
        "listRuleDrafts" => Some(page(vec![draft_view()])),
        "getRuleDraft" => Some(tagged(200, draft_view(), "d1")),
        "draftRule" => Some(tagged(201, draft_view(), "d1")),
        "replaceRuleDraft" => Some(tagged(200, draft_view(), "d2")),
        "testRuleDraft" | "exportRuleDraft" => Some(ok(
            202,
            json!({"id": "djb_0aaaaaaaaaaaaaaaaaaaaaaaaa", "status": "queued"}),
        )),
        "getDetectionJob" => Some(ok(
            200,
            json!({"id": "djb_0aaaaaaaaaaaaaaaaaaaaaaaaa", "status": "succeeded"}),
        )),
        "deleteRuleDraft" => Some(Reply::Bytes(
            204,
            "text/plain".into(),
            Vec::new(),
            Vec::new(),
        )),
        _ => None,
    });
    good(&s, &["rule-drafts", "ls"]);
    good(&s, &["rule-drafts", "get", DRAFT]);
    let o = good(&s, &["rule-drafts", "get", DRAFT, "--rendered"]);
    assert_eq!(o.out, "title: r\ndetection: {}\n\n");
    good(
        &s,
        &[
            "rule-drafts",
            "create",
            "--format",
            "sigma",
            "--name",
            "r",
            "--session",
            SESSION,
            "--attack",
            "T1110",
            "--severity",
            "high",
        ],
    );
    let body = body_of(&s, "draftRule");
    assert_eq!(body["source"], json!({"session": SESSION}));
    assert_eq!(body["attack"], json!(["T1110"]));
    // Without a session or a specification the API would have nothing to make conditions of.
    let sent = s.requests().len();
    let o = rsh(&s.url())
        .args(["rule-drafts", "create", "--format", "sigma", "--name", "r"])
        .run();
    o.expect(2);
    assert!(o.err.contains("--session"), "{}", o.err);
    assert_eq!(s.requests().len(), sent, "an incomplete draft was sent");
    good(&s, &["rule-drafts", "test", DRAFT]);
    rsh(&s.url())
        .args(["rule-drafts", "export", DRAFT])
        .run()
        .expect(2);
    assert_eq!(s.count_op("exportRuleDraft"), 0);
    good(&s, &["rule-drafts", "export", DRAFT, "--yes"]);
    good(
        &s,
        &["rule-drafts", "job", "djb_0aaaaaaaaaaaaaaaaaaaaaaaaa"],
    );
    good(&s, &["rule-drafts", "delete", DRAFT, "--yes"]);
    assert_eq!(if_match_of(&s, "testRuleDraft").as_deref(), Some("\"d1\""));
    assert_eq!(
        if_match_of(&s, "exportRuleDraft").as_deref(),
        Some("\"d1\"")
    );
}

fn search_view(q: &str, operation: &str) -> Value {
    json!({"id": SEARCH, "spec": {"id": SEARCH, "name": "n", "operation_id": operation, "q": q},
        "meta": {"etag": "\"v1\""}})
}

#[test]
fn saved_searches_check_the_filter_and_run_only_lists() {
    let s = server(|op| match op {
        "listSavedSearches" => Some(page(vec![search_view("decoy.id:x", "searchSessions")])),
        "getSavedSearch" => Some(tagged(
            200,
            search_view("source.ip:198.51.100.9", "searchSessions"),
            "v1",
        )),
        "createSavedSearch" => Some(tagged(201, search_view("a:b", "listAlerts"), "v1")),
        "replaceSavedSearch" => Some(tagged(200, search_view("a:b", "searchSessions"), "v2")),
        "deleteSavedSearch" => Some(Reply::Bytes(
            204,
            "text/plain".into(),
            Vec::new(),
            Vec::new(),
        )),
        "searchSessions" => Some(page(vec![json!({"id": SESSION})])),
        "getListFields" => Some(ok(
            200,
            json!({"operation_id": "searchSessions", "fields": [
            {"name": "source.ip", "type": "ip", "description": "", "sortable": true, "exported": true}],
            "default_sort": "-start"}),
        )),
        _ => None,
    });
    good(&s, &["searches", "ls"]);
    good(&s, &["searches", "get", SEARCH]);
    good(
        &s,
        &[
            "searches",
            "save",
            "--name",
            "n",
            "-q",
            "source.ip:198.51.100.9",
            "--shared",
            "--yes",
        ],
    );
    assert_eq!(
        body_of(&s, "createSavedSearch")["operation_id"],
        "searchSessions"
    );
    let o = good(&s, &["searches", "run", SEARCH]);
    assert!(o.out.contains(SESSION), "{}", o.out);
    let run = s
        .requests()
        .into_iter()
        .find(|r| r.op() == "searchSessions")
        .expect("run");
    assert_eq!(run.query_value("q"), Some("source.ip:198.51.100.9"));
    good(&s, &["searches", "update", SEARCH, "--name", "other"]);
    assert_eq!(body_of(&s, "replaceSavedSearch")["name"], "other");
    assert_eq!(
        if_match_of(&s, "replaceSavedSearch").as_deref(),
        Some("\"v1\"")
    );
    good(&s, &["searches", "delete", SEARCH, "--yes"]);
    s.assert_valid();

    // A filter naming a field the list does not have is refused, and so is a saved "list"
    // that would change something.
    let o = rsh(&s.url())
        .args(["searches", "save", "--name", "n", "-q", "nosuch:1"])
        .run();
    o.expect(2);
    assert!(o.err.contains("nosuch"), "{}", o.err);
    let s = server(|op| {
        (op == "getSavedSearch").then(|| tagged(200, search_view("", "closeAlert"), "v1"))
    });
    let o = rsh(&s.url()).args(["searches", "run", SEARCH]).run();
    o.expect(2);
    assert_eq!(ops(&s), ["getSavedSearch"]);
}

#[test]
fn a_saved_search_that_other_people_see_is_confirmed() {
    // What the server holds; `shared` decides whether others see it.
    let server_of = |shared: bool| {
        server(move |op| {
            let mut view = search_view("source.ip:198.51.100.9", "searchSessions");
            view["spec"]["shared"] = json!(shared);
            match op {
                "getSavedSearch" => Some(tagged(200, view, "v1")),
                "createSavedSearch" => Some(tagged(201, view, "v1")),
                "replaceSavedSearch" => Some(tagged(200, view, "v2")),
                "getListFields" => Some(ok(
                    200,
                    json!({"operation_id": "searchSessions", "default_sort": "-start", "fields": [
                        {"name": "source.ip", "type": "ip", "description": "",
                         "sortable": true, "exported": true}]}),
                )),
                _ => None,
            }
        })
    };
    let save = [
        "searches",
        "save",
        "--name",
        "n",
        "-q",
        "source.ip:198.51.100.9",
    ];
    let update = |more: &[&str]| -> Vec<String> {
        ["searches", "update", SEARCH]
            .iter()
            .chain(more)
            .map(|a| (*a).to_owned())
            .collect()
    };
    // (the stored search is shared, the command, needs --yes)
    let cases: [(bool, Vec<String>, bool); 6] = [
        (false, save.iter().map(|a| (*a).to_owned()).collect(), false),
        (
            false,
            save.iter()
                .chain(&["--shared"])
                .map(|a| (*a).to_owned())
                .collect(),
            true,
        ),
        (false, update(&["--name", "other"]), false),
        (false, update(&["--shared", "true"]), true),
        (true, update(&["--name", "other"]), true),
        (true, update(&["--shared", "false"]), true),
    ];
    for (shared, args, confirmed) in cases {
        let what = format!("{} (stored shared: {shared})", args.join(" "));
        let s = server_of(shared);
        let o = rsh(&s.url()).args(&args).run();
        if confirmed {
            assert_eq!(o.code, 2, "{what}: {}", o.all());
            assert!(o.err.contains("--yes"), "{what}: {}", o.err);
            assert!(s.requests().iter().all(|r| !r.is_change()), "{what}");
            rsh(&s.url()).args(&args).args(["--yes"]).run().expect(0);
        } else {
            assert_eq!(o.code, 0, "{what}: {}", o.all());
        }
        assert_eq!(
            s.requests().iter().filter(|r| r.is_change()).count(),
            1,
            "{what}"
        );
        s.assert_valid();
    }
}

#[test]
fn an_archive_password_comes_from_a_file_and_is_not_printed() {
    let s = server(|op| match op {
        "createArtifactArchive" => Some(ok(
            202,
            json!({"status": "ready", "archive_sha256": sha_of(b"PK"),
            "password": "custom", "href": "/api/v1/objects/x", "job_id": "arc_0aaaaaaaaaaaaaaaaaaaaaaaaa"}),
        )),
        "downloadObject" => Some(Reply::Bytes(
            200,
            "application/zip".into(),
            b"PK".to_vec(),
            Vec::new(),
        )),
        _ => None,
    });
    let dir = tempfile::tempdir().expect("dir");
    let password = file_with(&dir, "pw", b"PW-CANARY-9\n", 0o600);
    let out = dir.path().join("s.zip");
    let archive = ["artifacts", "archive", SHA, "--reason", "analysis"];
    rsh(&s.url()).args(archive).run().expect(2);
    assert!(s.requests().is_empty(), "no --yes, nothing sent");
    let o = rsh(&s.url())
        .args(archive)
        .args(["--yes", "--encryption", "aes256", "--password-file"])
        .path_arg(&password)
        .args(["--out"])
        .path_arg(&out)
        .run();
    o.expect(0);
    assert!(!o.all().contains("PW-CANARY"), "{}", o.all());
    assert_eq!(std::fs::read(&out).expect("archive"), b"PK");
    assert_eq!(
        body_of(&s, "createArtifactArchive"),
        json!({"reason": "analysis", "encryption": "aes256", "password": "PW-CANARY-9"})
    );
    s.assert_valid();

    // There is no option that takes the password itself, and a prompt needs a terminal.
    let before = s.requests().len();
    rsh(&s.url())
        .args(archive)
        .args(["--password", "x", "--yes"])
        .run()
        .expect(2);
    let o = rsh(&s.url())
        .args(archive)
        .args(["--ask-password", "--yes"])
        .run();
    o.expect(2);
    assert!(o.err.contains("not on a terminal"), "{}", o.err);
    assert_eq!(s.requests().len(), before);
}
