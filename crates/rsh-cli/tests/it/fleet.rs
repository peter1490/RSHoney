//! `rsh fleet`: plan, apply, idempotence, `If-Match`, stops, two-person changes, prune.

use std::path::PathBuf;

use serde_json::{Value, json};

use crate::fake::Fake;
use crate::harness::{DECOY, DECOY2, rsh};

const FIXTURE: &str = include_str!("../fixtures/illustrative-fleet.yaml");

fn definition(dir: &tempfile::TempDir, name: &str, text: &str) -> PathBuf {
    let p = dir.path().join(name);
    std::fs::write(&p, text).expect("write definition");
    p
}

fn fixture(dir: &tempfile::TempDir) -> PathBuf {
    definition(dir, "fleet.yaml", FIXTURE)
}

fn internet_fixture(dir: &tempfile::TempDir) -> PathBuf {
    definition(
        dir,
        "internet.yaml",
        &FIXTURE.replace("exposure: internal", "exposure: external_unattributed"),
    )
}

fn p(path: &std::path::Path) -> String {
    path.display().to_string()
}

#[test]
fn the_fixture_starts_with_the_unverified_marker() {
    assert!(FIXTURE.starts_with("# UNVERIFIED — not captured from a reference system"));
}

#[test]
fn apply_creates_the_fleet_then_converges() {
    let f = Fake::start();
    let dir = tempfile::tempdir().expect("dir");
    let def = fixture(&dir);

    let o = rsh(&f.url()).args(["fleet", "plan", "-f", &p(&def)]).run();
    o.expect(0);
    for line in [
        "+ create    sensor sns_0aaaaaaaaaeaa8aaaaaaaaaaaa",
        "+ create    farm node farm-1",
        "+ create    twin pool linux-pool",
        "+ create    persona prs_0aaaaaaaaaeaa8aaaaaaaaaaaa",
        "+ create    decoy dcy_0aaaaaaaaaeaa8aaaaaaaaaaaa",
        "> lifecycle decoy dcy_0aaaaaaaaaeaa8aaaaaaaaaaaa: draft -> active",
    ] {
        assert!(o.out.contains(line), "missing `{line}` in\n{}", o.out);
    }
    assert!(f.server.changes().is_empty(), "plan changed something");
    rsh(&f.url())
        .args(["fleet", "plan", "-f", &p(&def), "--detailed-exitcode"])
        .run()
        .expect(8);

    let o = rsh(&f.url()).args(["fleet", "apply", "-f", &p(&def)]).run();
    o.expect(2);
    assert!(
        f.server.changes().is_empty(),
        "applied without confirmation"
    );

    let o = rsh(&f.url())
        .args(["fleet", "apply", "-f", &p(&def), "--yes"])
        .run();
    o.expect(0);
    let decoy = f.get("decoys", DECOY).expect("decoy created");
    assert_eq!(decoy.spec["lifecycle"], "active");
    assert_eq!(decoy.spec["exposure"], "internal");
    assert_eq!(f.ids("farm-nodes"), ["farm-1"]);
    let ops: Vec<String> = f
        .server
        .changes()
        .iter()
        .map(|r| r.op().to_owned())
        .collect();
    assert_eq!(
        ops,
        [
            "createSensor",
            "createFarmNode",
            "createTwinPool",
            "createPersona",
            "createDecoy",
            "setDecoyLifecycle"
        ]
    );
    let created = f
        .server
        .changes()
        .into_iter()
        .find(|r| r.op() == "createDecoy")
        .expect("create");
    assert_eq!(
        created.json()["lifecycle"],
        "draft",
        "decoys are created as drafts"
    );
    let lc = f
        .server
        .changes()
        .into_iter()
        .find(|r| r.op() == "setDecoyLifecycle")
        .expect("lifecycle");
    assert_eq!(
        lc.header("if-match"),
        Some(format!("\"decoys-{DECOY}-1\"").as_str())
    );
    f.server.assert_valid();

    // Idempotent: the server's defaults and paging do not produce a diff.
    let n = f.server.changes().len();
    let o = rsh(&f.url())
        .args(["fleet", "plan", "-f", &p(&def), "--detailed-exitcode"])
        .run();
    o.expect(0);
    assert!(o.out.contains("No changes."), "{}", o.out);
    rsh(&f.url())
        .args(["fleet", "apply", "-f", &p(&def), "--yes"])
        .run()
        .expect(0);
    assert_eq!(
        f.server.changes().len(),
        n,
        "a second apply changed something"
    );
    rsh(&f.url())
        .args(["fleet", "apply", "-f", &p(&def)])
        .run()
        .expect(0);
    f.server.assert_valid();
}

#[test]
fn json_plan_lists_changes_and_waiting() {
    let f = Fake::start();
    let dir = tempfile::tempdir().expect("dir");
    let o = rsh(&f.url())
        .args(["-o", "json", "fleet", "plan", "-f", &p(&fixture(&dir))])
        .run();
    o.expect(0);
    let v = o.json();
    assert_eq!(v["changes"].as_array().map(Vec::len), Some(6));
    assert_eq!(v["waiting"], json!([]));
    assert_eq!(v["changes"][4]["action"], "create");
    assert_eq!(v["changes"][4]["kind"], "decoys");
}

fn seed(f: &Fake) {
    f.put(
        "sensors",
        json!({"id": "sns_0aaaaaaaaaeaa8aaaaaaaaaaaa", "name": "old-name", "group": "eu-west",
               "addresses": ["198.51.100.10", "198.51.100.11"], "tunnel_public_key": "illustrative-not-a-key",
               "state": "active", "region": "set-by-someone-else"}),
    );
    f.put(
        "farm-nodes",
        json!({"name": "farm-1", "max_sessions": 8, "state": "active"}),
    );
}

#[test]
fn replace_sends_if_match_and_keeps_undeclared_members() {
    let f = Fake::start();
    seed(&f);
    let dir = tempfile::tempdir().expect("dir");
    let o = rsh(&f.url())
        .args(["fleet", "apply", "-f", &p(&fixture(&dir)), "--yes"])
        .run();
    o.expect(0);
    let put = f
        .server
        .changes()
        .into_iter()
        .find(|r| r.op() == "replaceSensor")
        .expect("replace");
    assert_eq!(
        put.header("if-match"),
        Some("\"sensors-sns_0aaaaaaaaaeaa8aaaaaaaaaaaa-1\"")
    );
    let body = put.json();
    assert_eq!(body["name"], "edge-1");
    assert_eq!(
        body["region"], "set-by-someone-else",
        "members the definition does not declare are kept"
    );
    let farm = f
        .server
        .changes()
        .into_iter()
        .find(|r| r.op() == "replaceFarmNode")
        .expect("replace farm");
    assert_eq!(farm.json()["max_sessions"], 64);
    f.server.assert_valid();
}

#[test]
fn a_precondition_failure_stops_the_apply() {
    let f = Fake::start();
    seed(&f);
    f.force("replaceSensor", 412, "precondition_failed");
    let dir = tempfile::tempdir().expect("dir");
    let o = rsh(&f.url())
        .args(["fleet", "apply", "-f", &p(&fixture(&dir)), "--yes"])
        .run();
    o.expect(5);
    assert!(o.err.contains("stopped at"), "{}", o.err);
    let ops: Vec<String> = f
        .server
        .changes()
        .iter()
        .map(|r| r.op().to_owned())
        .collect();
    assert_eq!(ops, ["replaceSensor"], "nothing after the refusal");
    let o = rsh(&f.url())
        .args([
            "-o",
            "json",
            "fleet",
            "apply",
            "-f",
            &p(&fixture(&dir)),
            "--yes",
        ])
        .run();
    o.expect(5);
    let v = o.json();
    assert_eq!(v["applied"], json!([]));
    assert_eq!(v["failed"]["action"], "replace");
}

#[test]
fn widening_exposure_files_one_request_and_waits() {
    let f = Fake::start();
    let dir = tempfile::tempdir().expect("dir");
    let def = internet_fixture(&dir);

    let o = rsh(&f.url()).args(["fleet", "plan", "-f", &p(&def)]).run();
    o.expect(0);
    assert!(o.out.contains("(staged: exposure lab)"), "{}", o.out);
    assert!(
        o.out
            .contains("decoy.exposure lab -> external_unattributed (two-person request to file)"),
        "{}",
        o.out
    );
    assert!(o.out.contains("(after the approval)"), "{}", o.out);

    // Filing a request needs a reason; nothing is sent without one.
    let o = rsh(&f.url())
        .args(["fleet", "apply", "-f", &p(&def), "--yes"])
        .run();
    o.expect(2);
    assert!(o.err.contains("--reason"), "{}", o.err);
    assert!(f.server.changes().is_empty());

    let o = rsh(&f.url())
        .args([
            "fleet",
            "apply",
            "-f",
            &p(&def),
            "--yes",
            "--reason",
            "CHG-7: campaign",
        ])
        .run();
    o.expect(4);
    let decoy = f.get("decoys", DECOY).expect("decoy");
    assert_eq!(
        decoy.spec["exposure"], "lab",
        "created with a non-internet exposure"
    );
    assert_eq!(
        decoy.spec["lifecycle"], "draft",
        "lifecycle waits for the approval"
    );
    let approvals = f.approvals();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0]["kind"], "decoy.exposure");
    assert_eq!(approvals[0]["object_id"], DECOY);
    assert_eq!(
        approvals[0]["change"],
        json!({"exposure": "external_unattributed"})
    );
    assert_eq!(approvals[0]["reason"], "CHG-7: campaign");
    let id = approvals[0]["id"].as_str().unwrap_or("").to_owned();
    assert!(
        o.err.contains(&id),
        "the approval id is reported:\n{}",
        o.err
    );
    assert!(
        !f.server
            .changes()
            .iter()
            .any(|r| r.op() == "replaceDecoy" || r.op() == "setDecoyLifecycle"),
        "no workaround was attempted"
    );

    // A second run finds the open request and files nothing new.
    let n = f.server.changes().len();
    let o = rsh(&f.url())
        .args([
            "fleet",
            "apply",
            "-f",
            &p(&def),
            "--yes",
            "--reason",
            "CHG-7: campaign",
        ])
        .run();
    o.expect(4);
    assert!(o.err.contains(&id), "{}", o.err);
    assert_eq!(f.server.changes().len(), n, "a second apply sent changes");
    assert_eq!(f.approvals().len(), 1);
    let o = rsh(&f.url()).args(["fleet", "plan", "-f", &p(&def)]).run();
    assert!(
        o.out.contains(&format!("request {id} is pending")),
        "{}",
        o.out
    );

    // Once a person approved and executed it, the lifecycle change follows.
    f.set_approval_status("executed");
    let mut d = f.get("decoys", DECOY).expect("decoy").spec;
    d["exposure"] = json!("external_unattributed");
    f.put("decoys", d);
    let o = rsh(&f.url())
        .args(["fleet", "apply", "-f", &p(&def), "--yes"])
        .run();
    o.expect(0);
    assert_eq!(
        f.get("decoys", DECOY).expect("decoy").spec["lifecycle"],
        "active"
    );
    f.server.assert_valid();
}

#[test]
fn an_unexpected_approval_required_stops_without_a_workaround() {
    let f = Fake::start();
    seed(&f);
    f.force("replaceSensor", 409, "approval_required");
    let dir = tempfile::tempdir().expect("dir");
    let o = rsh(&f.url())
        .args([
            "fleet",
            "apply",
            "-f",
            &p(&fixture(&dir)),
            "--yes",
            "--reason",
            "x",
        ])
        .run();
    o.expect(4);
    let ops: Vec<String> = f
        .server
        .changes()
        .iter()
        .map(|r| r.op().to_owned())
        .collect();
    assert_eq!(ops, ["replaceSensor"]);
    assert!(f.approvals().is_empty());
}

#[test]
fn api_keys_cannot_file_requests_and_the_run_exits_pending() {
    let f = Fake::start();
    f.state.lock().expect("state").human_required = true;
    let dir = tempfile::tempdir().expect("dir");
    let o = rsh(&f.url())
        .args([
            "fleet",
            "apply",
            "-f",
            &p(&internet_fixture(&dir)),
            "--yes",
            "--reason",
            "x",
        ])
        .run();
    o.expect(4);
    assert!(o.err.contains("a person must file it"), "{}", o.err);
    assert!(f.approvals().is_empty());
    assert_eq!(
        f.get("decoys", DECOY).expect("decoy").spec["exposure"],
        "lab"
    );
    assert_eq!(f.server.count_op("createApproval"), 1);
}

#[test]
fn egress_changes_are_requests_too() {
    let f = Fake::start();
    let dir = tempfile::tempdir().expect("dir");
    let text = FIXTURE.replace(
        "    exposure: internal\n",
        "    exposure: internal\n    egress: {mode: fake_internet}\n",
    );
    let def = definition(&dir, "egress.yaml", &text);
    let o = rsh(&f.url())
        .args(["-o", "json", "fleet", "plan", "-f", &p(&def)])
        .run();
    o.expect(0);
    let v = o.json();
    let approval = v["changes"]
        .as_array()
        .and_then(|a| a.iter().find(|s| s["action"] == "approval"))
        .cloned()
        .unwrap_or(Value::Null);
    assert_eq!(approval["approval_kind"], "decoy.egress_policy");
    assert_eq!(
        approval["change"],
        json!({"egress": {"mode": "fake_internet"}})
    );
    let create = v["changes"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .find(|s| s["kind"] == "decoys" && s["action"] == "create")
        })
        .cloned()
        .unwrap_or(Value::Null);
    assert!(
        create["body"].get("egress").is_none(),
        "created with the default egress: {create}"
    );
    // The lifecycle change waits for the request.
    let o = rsh(&f.url())
        .args(["fleet", "apply", "-f", &p(&def), "--yes", "--reason", "x"])
        .run();
    o.expect(4);
    assert_eq!(
        f.get("decoys", DECOY).expect("decoy").spec["egress"]["mode"],
        "deny_all"
    );
    assert_eq!(f.approvals()[0]["kind"], "decoy.egress_policy");
    f.server.assert_valid();
}

#[test]
fn prune_deletes_only_declared_kinds_and_retires_first() {
    let f = Fake::start();
    let dir = tempfile::tempdir().expect("dir");
    let decoy_only = format!(
        "# UNVERIFIED — not captured from a reference system\nversion: 1\ndecoys:\n{}",
        {
            let start = FIXTURE.find("  - id: dcy_").expect("decoy in fixture");
            &FIXTURE[start..]
        }
    );
    let def = definition(&dir, "decoys.yaml", &decoy_only);
    rsh(&f.url())
        .args(["fleet", "apply", "-f", &p(&def), "--yes"])
        .run()
        .expect(0);
    let mut extra = f.get("decoys", DECOY).expect("decoy").spec;
    extra["id"] = json!(DECOY2);
    f.put("decoys", extra);
    f.put("twin-pools", json!({"name": "old-pool"}));

    let o = rsh(&f.url()).args(["fleet", "plan", "-f", &p(&def)]).run();
    assert!(
        o.out.contains("No changes."),
        "without --prune nothing is deleted:\n{}",
        o.out
    );

    let o = rsh(&f.url())
        .args(["fleet", "plan", "-f", &p(&def), "--prune"])
        .run();
    assert!(
        o.out.contains(&format!(
            "- delete    decoy {DECOY2} (retire from active first)"
        )),
        "{}",
        o.out
    );
    assert!(!o.out.contains("old-pool"), "{}", o.out);

    let n = f.server.changes().len();
    rsh(&f.url())
        .args(["fleet", "apply", "-f", &p(&def), "--prune", "--yes"])
        .run()
        .expect(0);
    let ops: Vec<(String, Value)> = f.server.changes()[n..]
        .iter()
        .map(|r| (r.op().to_owned(), r.json()))
        .collect();
    assert_eq!(
        ops[0],
        ("setDecoyLifecycle".to_owned(), json!({"state": "retired"}))
    );
    assert_eq!(ops[1].0, "deleteDecoy");
    assert_eq!(ops.len(), 2);
    assert!(f.get("decoys", DECOY2).is_none());
    assert!(f.get("decoys", DECOY).is_some());
    assert!(
        f.get("twin-pools", "old-pool").is_some(),
        "undeclared kinds are never pruned"
    );
    f.server.assert_valid();
}

#[test]
fn definitions_are_checked_before_any_request() {
    let f = Fake::start();
    let dir = tempfile::tempdir().expect("dir");
    let cases = [
        ("unknown member", FIXTURE.replace("version: 1\n", "version: 1\nrouters: []\n")),
        ("wrong version", FIXTURE.replace("version: 1\n", "version: 2\n")),
        ("approvals declared", FIXTURE.replace("    lifecycle: active\n", "    lifecycle: active\n    approvals: []\n")),
        ("transient lifecycle", FIXTURE.replace("    lifecycle: active\n", "    lifecycle: deploying\n")),
        ("outside the schema", FIXTURE.replace("max_sessions: 64", "max_sessions: lots")),
        ("unknown field", FIXTURE.replace("max_sessions: 64", "max_sessions: 64\n    colour: red")),
        ("duplicate key", FIXTURE.replace("farm_nodes:\n  - name: farm-1\n", "farm_nodes:\n  - name: farm-1\n    max_sessions: 1\n    state: active\n  - name: farm-1\n")),
        ("not yaml", "version: [1".to_owned()),
    ];
    for (what, text) in cases {
        let def = definition(&dir, "bad.yaml", &text);
        let o = rsh(&f.url()).args(["fleet", "plan", "-f", &p(&def)]).run();
        assert_eq!(o.code, 2, "{what}: {}\n{}", o.out, o.err);
        o.assert_terminal_safe();
    }
    assert!(
        f.server.requests().is_empty(),
        "a bad definition reached the API"
    );
}

#[test]
fn schema_and_new_id_work_offline() {
    let o = crate::harness::bare().args(["fleet", "schema"]).run();
    o.expect(0);
    let v = o.json();
    assert!(v["$schema"].as_str().is_some_and(|s| s.contains("2020-12")));
    assert!(v["properties"]["decoys"].is_object());
    assert!(v["properties"]["version"].is_object());
    let o = crate::harness::bare()
        .args(["fleet", "new-id", "decoy"])
        .run();
    o.expect(0);
    let id = o.out.trim();
    let re = regex::Regex::new("^dcy_[0-7][0-9a-hjkmnp-tv-z]{25}$").expect("regex");
    assert!(re.is_match(id), "{id}");
}

#[test]
fn an_id_the_api_would_refuse_is_refused_before_anything_is_created() {
    // The contract's pattern allows any 26-character suffix, the API only a UUIDv7: found at
    // `apply`, it would be after the kinds before it were already created.
    let f = Fake::start();
    let dir = tempfile::tempdir().expect("dir");
    let mut changed = 0;
    for (good, bad) in [
        (
            "sns_0aaaaaaaaaeaa8aaaaaaaaaaaa",
            "sns_0aaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (
            "prs_0aaaaaaaaaeaa8aaaaaaaaaaaa",
            "prs_0aaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (
            "dcy_0aaaaaaaaaeaa8aaaaaaaaaaaa",
            "dcy_0aaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
    ] {
        let text = FIXTURE.replace(&format!("id: {good}"), &format!("id: {bad}"));
        changed += usize::from(text != FIXTURE);
        let def = definition(&dir, "bad.yaml", &text);
        for command in ["plan", "apply"] {
            let o = rsh(&f.url())
                .args(["fleet", command, "-f", &p(&def), "--yes"])
                .run();
            o.expect(2);
            assert!(o.err.contains("UUIDv7"), "{bad}: {}", o.err);
        }
    }
    assert_eq!(changed, 3, "the fixture no longer declares these ids");
    assert!(
        f.server.requests().is_empty(),
        "a definition with a refused id reached the API"
    );
}
