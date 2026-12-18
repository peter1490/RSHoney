//! The curated commands: what they send and what they print.

use serde_json::json;

use crate::harness::{ALERT, APPROVAL, DECOY, file_with, rsh};
use crate::server::{Reply, Server, json, problem};

fn alert_server() -> Server {
    Server::start(|r| match r.op() {
        "getAlert" => Reply::Json(
            200,
            json!({"id": ALERT, "status": "open"}),
            vec![("ETag".into(), "\"alr-1\"".into())],
        ),
        "acknowledgeAlert" | "closeAlert" => Reply::Json(
            200,
            json!({"id": ALERT, "status": "acknowledged"}),
            vec![("ETag".into(), "\"alr-2\"".into())],
        ),
        _ => problem(404, "not_found"),
    })
}

#[test]
fn whoami_prints_the_caller() {
    let s = Server::start(|_| {
        json(
            200,
            json!({"id": "usr_1", "kind": "user", "display_name": "Ana", "roles": ["analyst"],
            "permissions": [{"permission": "data.read", "mode": "direct"}], "grants": []}),
        )
    });
    let o = rsh(&s.url()).args(["whoami"]).run();
    o.expect(0);
    assert!(
        o.out.contains("usr_1") && o.out.contains("data.read"),
        "{}",
        o.out
    );
    s.assert_valid();
}

#[test]
fn alert_ack_reads_the_entity_tag_and_sends_it() {
    let s = alert_server();
    let o = rsh(&s.url()).args(["alerts", "ack", ALERT]).run();
    o.expect(0);
    let reqs = s.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].op(), "getAlert");
    assert_eq!(reqs[1].op(), "acknowledgeAlert");
    assert_eq!(reqs[1].header("if-match"), Some("\"alr-1\""));
    s.assert_valid();
}

#[test]
fn alert_close_needs_a_contract_reason() {
    let s = alert_server();
    let o = rsh(&s.url())
        .args(["alerts", "close", ALERT, "--reason", "because", "--yes"])
        .run();
    o.expect(2);
    assert!(s.requests().is_empty());
    let o = rsh(&s.url())
        .args([
            "alerts",
            "close",
            ALERT,
            "--reason",
            "false_positive",
            "--comment",
            "lab",
            "--yes",
        ])
        .run();
    o.expect(0);
    let close = s
        .requests()
        .into_iter()
        .find(|r| r.op() == "closeAlert")
        .expect("close sent");
    assert_eq!(
        close.json(),
        json!({"reason": "false_positive", "comment": "lab"})
    );
    s.assert_valid();
}

#[test]
fn decoy_lifecycle_commands_use_the_lifecycle_operation() {
    let s = Server::start(|r| match r.op() {
        "getDecoy" => Reply::Json(
            200,
            json!({"id": DECOY, "spec": {}, "meta": {"etag": "\"d-1\""}}),
            vec![("ETag".into(), "\"d-1\"".into())],
        ),
        "setDecoyLifecycle" => json(200, json!({"id": DECOY})),
        _ => problem(404, "not_found"),
    });
    for (cmd, state) in [
        ("deploy", "active"),
        ("pause", "paused"),
        ("retire", "retired"),
    ] {
        let o = rsh(&s.url()).args(["decoys", cmd, DECOY, "--yes"]).run();
        o.expect(0);
        let last = s.requests().pop().expect("request");
        assert_eq!(last.op(), "setDecoyLifecycle");
        assert_eq!(last.json(), json!({"state": state}));
        assert_eq!(last.header("if-match"), Some("\"d-1\""));
    }
    let before = s.requests().len();
    let o = rsh(&s.url()).args(["decoys", "retire", DECOY]).run();
    o.expect(2);
    assert_eq!(
        s.requests().len(),
        before,
        "nothing sent without confirmation"
    );
    s.assert_valid();
}

#[test]
fn approvals_flow_commands() {
    let s = Server::start(|r| match r.op() {
        "createApproval" => json(201, json!({"id": APPROVAL, "status": "pending"})),
        "approveApproval" | "rejectApproval" | "executeApproval" => {
            json(200, json!({"id": APPROVAL, "status": "approved"}))
        }
        _ => problem(404, "not_found"),
    });
    let o = rsh(&s.url())
        .args([
            "approvals",
            "request",
            "--kind",
            "decoy.exposure",
            "--object",
            DECOY,
            "--change",
            "-",
            "--reason",
            "CHG-1",
            "--yes",
        ])
        .stdin(br#"{"exposure":"external_unattributed"}"#)
        .run();
    o.expect(0);
    assert!(o.err.contains(APPROVAL), "{}", o.err);
    let req = s.requests().pop().expect("request");
    assert_eq!(
        req.json(),
        json!({"kind": "decoy.exposure", "object_id": DECOY, "reason": "CHG-1", "change": {"exposure": "external_unattributed"}})
    );
    rsh(&s.url())
        .args(["approvals", "approve", APPROVAL, "--comment", "ok", "--yes"])
        .run()
        .expect(0);
    rsh(&s.url())
        .args(["approvals", "reject", APPROVAL, "--yes"])
        .run()
        .expect(0);
    rsh(&s.url())
        .args(["approvals", "execute", APPROVAL, "--yes"])
        .run()
        .expect(0);
    let ops: Vec<String> = s.requests().iter().map(|r| r.op().to_owned()).collect();
    assert_eq!(
        ops,
        [
            "createApproval",
            "approveApproval",
            "rejectApproval",
            "executeApproval"
        ]
    );
    s.assert_valid();
}

#[test]
fn approval_required_from_the_api_exits_4() {
    let s = Server::start(|_| problem(409, "approval_required"));
    let o = rsh(&s.url())
        .args(["decoys", "deploy", DECOY, "--if-match", "\"d\"", "--yes"])
        .run();
    o.expect(4);
    assert_eq!(s.requests().len(), 1);
}

#[test]
fn feeds_add_wraps_a_bare_array() {
    let s = Server::start(|_| {
        json(
            200,
            json!({"accepted": [{"key": "198.51.100.9"}], "rejected": [], "entry_count": 1}),
        )
    });
    let dir = tempfile::tempdir().expect("dir");
    let f = file_with(
        &dir,
        "entries.json",
        br#"[{"indicator":{"kind":"address","value":"198.51.100.9"},"confidence":80,"first_seen":"2026-01-01T00:00:00Z","last_seen":"2026-01-02T00:00:00Z","source_class":"commodity_bot"}]"#,
        0o600,
    );
    let feed = "fed_0aaaaaaaaaaaaaaaaaaaaaaaaa";
    let o = rsh(&s.url())
        .args([
            "feeds",
            "add",
            feed,
            "--entries",
            &format!("@{}", f.display()),
            "--yes",
        ])
        .run();
    o.expect(0);
    assert!(o.err.contains("accepted 1"), "{}", o.err);
    let body = s.requests()[0].json();
    assert!(body["entries"].is_array());
    s.assert_valid();
}

#[test]
fn kill_switch_engage_sends_scope_target_and_reason() {
    let s = Server::start(|_| {
        json(
            201,
            json!({"id": "kil_0aaaaaaaaaaaaaaaaaaaaaaaaa", "scope": "decoy"}),
        )
    });
    let o = rsh(&s.url())
        .args([
            "kill-switch",
            "engage",
            "--scope",
            "decoy",
            "--target",
            DECOY,
            "--reason",
            "drill",
            "--yes",
        ])
        .run();
    o.expect(0);
    assert_eq!(
        s.requests()[0].json(),
        json!({"scope": "decoy", "target": DECOY, "reason": "drill"})
    );
    s.assert_valid();
}
