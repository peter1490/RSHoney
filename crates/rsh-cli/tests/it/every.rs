//! Every leaf command of `rsh`, run against a server that answers each operation with an
//! instance of its response schema (generated from the embedded contract, so a member the
//! contract does not have is never served). For each command:
//!
//! * it sends exactly the operations listed, each of them valid against the contract;
//! * a command that asks for confirmation sends no change without `--yes`, and the others run
//!   without it (the README's "Confirmation" paragraph);
//! * every column of a list's table reads a member the contract's row has.
//!
//! A command added to the command line without a case here fails
//! [`every_leaf_command_has_a_case`]. The answers are generated, not captured; what each
//! command does with real values is in `groups.rs`, `workflows.rs` and `realapi.rs`.

use std::collections::BTreeSet;
use std::path::Path;

use base64::Engine;
use clap::CommandFactory;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::harness::{Outcome, file_with, rsh};
use crate::server::{Recorded, Reply, Server};

const SESSION: &str = "ses_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const ALERT: &str = "alr_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const DECOY: &str = "dcy_0aaaaaaaaaeaa8aaaaaaaaaaaa";
const PERSONA: &str = "prs_0aaaaaaaaaeaa8aaaaaaaaaaaa";
const APPROVAL: &str = "apv_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const KILL: &str = "ksw_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const FEED: &str = "fed_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const CASE: &str = "cas_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const TOKEN: &str = "tok_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const MISS: &str = "mis_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const CANDIDATE: &str = "nov_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const DISCLOSURE: &str = "dsc_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const ACTOR: &str = "act_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const ACTOR2: &str = "act_0bbbbbbbbbbbbbbbbbbbbbbbbb";
const OPERATION: &str = "aop_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const ROUTE: &str = "rte_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const WINDOW: &str = "mnt_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const REPORT: &str = "rpt_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const SCHEDULE: &str = "rsc_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const DRAFT: &str = "rdr_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const JOB: &str = "djb_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const SEARCH: &str = "svs_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY_ID: &str = "key_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const GRANT: &str = "grt_0aaaaaaaaaaaaaaaaaaaaaaaaa";
const INTEGRATION: &str = "int_0aaaaaaaaaaaaaaaaaaaaaaaaa";

/// The bytes every download answers, and their digest.
const OBJECT: &[u8] = b"PK";

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// One run of one leaf command.
struct Case {
    args: Vec<String>,
    /// The operations it sends, in order.
    ops: Vec<&'static str>,
    /// Asks for confirmation (needs `--yes` off a terminal).
    confirm: bool,
    /// Prints a table whose every column must be filled from the row.
    columns: bool,
}

fn run(args: &[&str], ops: &[&'static str]) -> Case {
    Case {
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        ops: ops.to_vec(),
        confirm: false,
        columns: false,
    }
}

impl Case {
    /// Asks for confirmation.
    fn yes(mut self) -> Self {
        self.confirm = true;
        self
    }

    /// Its table's columns are all filled.
    fn table(mut self) -> Self {
        self.columns = true;
        self
    }

    fn name(&self) -> String {
        self.args.join(" ")
    }
}

// ---------------------------------------------------------------------------------------------
// The contract's response schemas, instantiated.
// ---------------------------------------------------------------------------------------------

fn document() -> Value {
    serde_json::from_str(rsh_cli::contract::EMBEDDED).expect("the contract is JSON")
}

fn deref<'a>(doc: &'a Value, v: &'a Value) -> &'a Value {
    match v.get("$ref").and_then(Value::as_str) {
        Some(r) => doc
            .pointer(r.trim_start_matches('#'))
            .unwrap_or_else(|| panic!("dangling {r}")),
        None => v,
    }
}

/// The success status and response schema of an operation.
fn success(doc: &Value, operation: &str) -> Option<(u16, Option<Value>)> {
    let paths = doc.get("paths")?.as_object()?;
    let op = paths
        .values()
        .filter_map(Value::as_object)
        .flat_map(Map::values)
        .find(|o| o.get("operationId").and_then(Value::as_str) == Some(operation))?;
    let (status, response) = op
        .get("responses")?
        .as_object()?
        .iter()
        .find(|(s, _)| s.starts_with('2'))?;
    let response = deref(doc, response);
    Some((
        status.parse().ok()?,
        response
            .pointer("/content/application~1json/schema")
            .cloned(),
    ))
}

/// A value of `schema` with every member present: the point is that a command reading a
/// member of the answer finds it when, and only when, the contract has it.
fn instance(doc: &Value, schema: &Value, name: &str, depth: usize) -> Value {
    if depth > 8 {
        return Value::Null;
    }
    let schema = deref(doc, schema);
    for union in ["oneOf", "anyOf"] {
        if let Some(variants) = schema.get(union).and_then(Value::as_array) {
            let first = variants
                .iter()
                .find(|v| v.get("type").and_then(Value::as_str) != Some("null"));
            return first.map_or(Value::Null, |v| instance(doc, v, name, depth + 1));
        }
    }
    if let Some(all) = schema.get("allOf").and_then(Value::as_array) {
        let mut out = Map::new();
        for part in all {
            if let Value::Object(m) = instance(doc, part, name, depth + 1) {
                out.extend(m);
            }
        }
        return Value::Object(out);
    }
    if let Some(c) = schema.get("const") {
        return c.clone();
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return values
            .iter()
            .find(|v| !v.is_null())
            .cloned()
            .unwrap_or(Value::Null);
    }
    let ty = match schema.get("type") {
        Some(Value::String(t)) => Some(t.as_str()),
        Some(Value::Array(types)) => types
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null"),
        _ => schema.get("properties").map(|_| "object"),
    };
    match ty {
        Some("object") => {
            let mut out = Map::new();
            if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
                for (k, s) in properties {
                    // A page is the last page.
                    let v = if k == "next_cursor" {
                        Value::Null
                    } else {
                        instance(doc, s, k, depth + 1)
                    };
                    out.insert(k.clone(), v);
                }
            } else if let Some(s) = schema.get("additionalProperties").filter(|s| s.is_object()) {
                out.insert("k".to_owned(), instance(doc, s, name, depth + 1));
            }
            Value::Object(out)
        }
        Some("array") => schema.get("items").map_or_else(
            || json!([]),
            |items| json!([instance(doc, items, name, depth + 1)]),
        ),
        Some("integer" | "number") => json!(7),
        Some("boolean") => json!(true),
        Some("null") => Value::Null,
        _ => match schema.get("format").and_then(Value::as_str) {
            Some("date-time") => json!("2026-05-01T00:00:00Z"),
            _ => json!(format!("x-{name}")),
        },
    }
}

// ---------------------------------------------------------------------------------------------
// The server.
// ---------------------------------------------------------------------------------------------

/// The members a command compares or decodes, set on top of the generated answer.
fn answer(doc: &Value, r: &Recorded) -> Reply {
    let op = r.op().to_owned();
    let export = r.query_value("format").is_some();
    if op == "downloadObject" || export {
        let media = if export {
            "text/csv"
        } else {
            "application/zip"
        };
        return Reply::Bytes(200, media.to_owned(), OBJECT.to_vec(), Vec::new());
    }
    let Some((status, schema)) = success(doc, &op) else {
        return Reply::Problem(404, "not_found".to_owned(), Vec::new());
    };
    let Some(schema) = schema else {
        return Reply::Bytes(status, "text/plain".to_owned(), Vec::new(), Vec::new());
    };
    let mut v = instance(doc, &schema, "answer", 0);
    let meta = json!({"etag": "\"v1\"", "revision": 1});
    match op.as_str() {
        "listSensors" => v = json!({"items": [], "next_cursor": null}),
        "getListFields" => {
            v = json!({"operation_id": "searchSessions", "default_sort": "-started_at",
                "fields": [{"name": "severity", "type": "keyword", "description": "",
                    "sortable": true, "exported": true, "values": ["low", "high"]}]});
        }
        "getSavedSearch" => {
            v = json!({"id": SEARCH, "meta": meta, "spec": {"id": SEARCH, "name": "n",
                "operation_id": "searchSessions", "q": "severity:high"}});
        }
        "getNotificationRoute" => {
            v = json!({"id": ROUTE, "meta": meta, "spec": {"id": ROUTE, "name": "soc",
                "channel": "chat", "min_severity": "high"}});
        }
        "listReportSchedules" => {
            v["items"][0]["id"] = json!(SCHEDULE);
            v["items"][0]["etag"] = json!("\"v1\"");
        }
        "listMisses" => {
            v["items"][0]["id"] = json!(MISS);
            v["items"][0]["etag"] = json!("\"m1\"");
        }
        "getRetention" => {
            v = json!({"revision": 1, "enforced": true, "etag": "\"v1\"",
                "floors": {"audit_min_days": 395},
                "settings": {"audit_min_days": 395, "captures_days": 30, "credentials_days": 90,
                    "downsample_lag_hours": 24, "events_hot_days": 30, "events_total_days": 365,
                    "source_rollup_days": 365, "staging_days": 7}});
        }
        "getReport" => {
            v["status"] = json!({"state": "ready",
                "output": {"sha256": sha(OBJECT), "media_type": "text/html", "size": 2}});
        }
        "createArtifactArchive" => {
            v["status"] = json!("ready");
            v["archive_sha256"] = json!(sha(OBJECT));
        }
        "getNoveltyCandidate" => {
            v["example"]["raw_base64"] =
                json!(base64::engine::general_purpose::STANDARD.encode(b"example"));
        }
        "getSessionLabEvidence" => {
            let bytes = b"reference";
            v = json!({"session": SESSION, "encoding": "base64", "references": [
                {"sha256": sha(bytes), "length": bytes.len(), "truncated": false,
                 "data_b64": base64::engine::general_purpose::STANDARD.encode(bytes)}]});
        }
        _ => {}
    }
    Reply::Json(status, v, vec![("ETag".to_owned(), "\"v1\"".to_owned())])
}

fn server() -> Server {
    let doc = document();
    Server::start(move |r| answer(&doc, r))
}

// ---------------------------------------------------------------------------------------------
// The cases.
// ---------------------------------------------------------------------------------------------

/// `@FILE` of a JSON specification.
fn spec(dir: &tempfile::TempDir, name: &str, body: &str) -> String {
    format!(
        "@{}",
        file_with(dir, name, body.as_bytes(), 0o600).display()
    )
}

fn cases(dir: &tempfile::TempDir) -> Vec<Case> {
    let text = |p: &Path| p.display().to_string();
    let out = |name: &str| text(&dir.path().join(name));
    let fleet = text(&file_with(
        dir,
        "fleet.yaml",
        b"version: 1\nsensors:\n  - id: sns_0aaaaaaaaaeaa8aaaaaaaaaaaa\n    name: edge-1\n    \
          group: eu-west\n    addresses: [198.51.100.10]\n    tunnel_public_key: \
          illustrative-not-a-key\n    state: active\n",
        0o600,
    ));
    let entries = spec(
        dir,
        "entries.json",
        r#"[{"indicator":{"kind":"address","value":"198.51.100.9"},"confidence":80,
            "first_seen":"2026-01-01T00:00:00Z","last_seen":"2026-01-02T00:00:00Z",
            "source_class":"commodity_bot"}]"#,
    );
    let route = spec(
        dir,
        "route.json",
        r#"{"name":"soc","channel":"chat","min_severity":"high"}"#,
    );
    let window = spec(
        dir,
        "window.json",
        r#"{"reason":"x","start":"2026-05-01T00:00:00Z","end":"2026-05-01T01:00:00Z"}"#,
    );
    let schedule = spec(
        dir,
        "schedule.json",
        r#"{"name":"weekly","kind":"weekly_soc_digest","cadence":"weekly","hour_utc":6,
            "weekday":"monday","recipients":["group:soc"]}"#,
    );
    let draft = spec(
        dir,
        "draft.json",
        r#"{"name":"r","format":"sigma","conditions":[{"field":"http.uri","value":"/etc/passwd"}]}"#,
    );
    let integration = spec(
        dir,
        "integration.json",
        r#"{"name":"edr","kind":"edr","endpoint":"https://edr.example.test"}"#,
    );
    let disclosure = spec(
        dir,
        "disclosure.json",
        r#"{"title":"t","product":"p","protocol":"http","summary":"s",
            "recipient":"psirt@example.test","recipient_kind":"vendor","reason":"r",
            "contact":"soc@example.test","lab_result":"reproduced",
            "first_seen":"2026-05-01T00:00:00Z"}"#,
    );
    let hash = sha(b"reference");
    let object = sha(OBJECT);
    let hash = hash.as_str();
    let object = object.as_str();

    vec![
        run(&["api", "listDecoys"], &["listDecoys"]),
        run(&["whoami"], &["whoAmI"]),
        // Sessions.
        run(&["sessions", "search"], &["searchSessions"]).table(),
        run(&["sessions", "get", SESSION], &["getSession"]),
        run(&["sessions", "custody", SESSION], &["getSessionCustody"]),
        run(&["sessions", "lab", SESSION], &["getSessionLabEvidence"]),
        run(
            &[
                "sessions",
                "lab",
                SESSION,
                "--reference",
                hash,
                "--out",
                &out("ref"),
            ],
            &["getSessionLabEvidence"],
        ),
        run(
            &[
                "sessions",
                "export",
                "--format",
                "csv",
                "--out",
                &out("sessions.csv"),
            ],
            &["searchSessions"],
        ),
        // Alerts.
        run(&["alerts", "ls"], &["listAlerts"]).table(),
        run(&["alerts", "get", ALERT], &["getAlert"]),
        run(&["alerts", "ack", ALERT], &["getAlert", "acknowledgeAlert"]),
        run(
            &["alerts", "link", ALERT, "--case", CASE],
            &["getAlert", "linkAlertToCase"],
        ),
        run(
            &["alerts", "close", ALERT, "--reason", "false_positive"],
            &["getAlert", "closeAlert"],
        ),
        // Decoys.
        run(&["decoys", "ls"], &["listDecoys"]).table(),
        run(&["decoys", "get", DECOY], &["getDecoy"]),
        run(
            &["decoys", "deploy", DECOY],
            &["getDecoy", "setDecoyLifecycle"],
        )
        .yes(),
        run(
            &["decoys", "pause", DECOY],
            &["getDecoy", "setDecoyLifecycle"],
        )
        .yes(),
        run(
            &["decoys", "retire", DECOY],
            &["getDecoy", "setDecoyLifecycle"],
        )
        .yes(),
        run(
            &[
                "decoys",
                "rotate",
                DECOY,
                "--address",
                "198.51.100.11",
                "--persona",
                PERSONA,
                "--reason",
                "burned",
            ],
            &["getDecoy", "rotateDecoy"],
        )
        .yes(),
        // Fleet.
        run(&["fleet", "plan", "-f", &fleet], &["listSensors"]),
        run(
            &["fleet", "apply", "-f", &fleet],
            &["listSensors", "createSensor"],
        )
        .yes(),
        run(&["fleet", "schema"], &[]),
        run(&["fleet", "new-id", "decoy"], &[]),
        // Kill switches and approvals.
        run(&["kill-switch", "ls"], &["listKillSwitches"]).table(),
        run(&["kill-switch", "get", KILL], &["getKillSwitch"]),
        run(
            &[
                "kill-switch",
                "engage",
                "--scope",
                "decoy",
                "--target",
                DECOY,
                "--reason",
                "drill",
            ],
            &["engageKillSwitch"],
        )
        .yes(),
        run(&["approvals", "ls"], &["listApprovals"]).table(),
        run(&["approvals", "get", APPROVAL], &["getApproval"]),
        run(
            &[
                "approvals",
                "request",
                "--kind",
                "decoy.exposure",
                "--object",
                DECOY,
                "--reason",
                "CHG-1",
            ],
            &["createApproval"],
        )
        .yes(),
        run(&["approvals", "approve", APPROVAL], &["approveApproval"]).yes(),
        run(&["approvals", "reject", APPROVAL], &["rejectApproval"]).yes(),
        run(&["approvals", "execute", APPROVAL], &["executeApproval"]).yes(),
        // Feeds and exploits.
        run(&["feeds", "ls"], &["listFeeds"]).table(),
        run(
            &["feeds", "add", FEED, "--entries", &entries],
            &["addFeedEntries"],
        )
        .yes(),
        run(&["exploits", "ls"], &["listExploits"]).table(),
        run(&["exploits", "get", "CVE-2026-1"], &["getExploit"]),
        run(&["exploits", "exposure", "CVE-2026-1"], &["getExposure"]).table(),
        // Cases.
        run(&["cases", "ls"], &["listCases"]).table(),
        run(&["cases", "get", CASE], &["getCase"]),
        run(&["cases", "create", "--title", "t"], &["createCase"]),
        run(
            &["cases", "update", CASE, "--status", "investigating"],
            &["getCase", "updateCase"],
        ),
        run(
            &["cases", "add-item", CASE, "--kind", "note", "--text", "n"],
            &["addCaseItem"],
        ),
        // Credentials and honeytokens.
        run(&["credentials", "attempts"], &["listCredentialAttempts"]).table(),
        run(&["credentials", "matches"], &["listDirectoryMatches"]).table(),
        run(
            &[
                "credentials",
                "export",
                "--list",
                "attempts",
                "--format",
                "csv",
                "--out",
                &out("attempts.csv"),
            ],
            &["listCredentialAttempts"],
        ),
        run(&["honeytokens", "ls"], &["listHoneytokens"]).table(),
        run(&["honeytokens", "get", TOKEN], &["getHoneytoken"]),
        run(&["honeytokens", "trips"], &["listTokenTrips"]).table(),
        // Profiles and campaigns.
        run(&["profiles", "ls"], &["listProfiles"]).table(),
        run(
            &["profiles", "scorecard", "nginx"],
            &["getFidelityScorecard"],
        ),
        run(&["campaigns", "templates"], &["listCampaignTemplates"]).table(),
        run(
            &[
                "campaigns",
                "apply",
                "edge",
                "--persona",
                PERSONA,
                "--reason",
                "r",
            ],
            &["applyCampaignTemplate"],
        )
        .yes(),
        // Misses.
        run(&["misses", "ls"], &["listMisses"]).table(),
        run(&["misses", "replay", MISS], &["replayMiss"]),
        run(
            &["misses", "close", MISS, "--resolution", "wont_fix"],
            &["listMisses", "closeMiss"],
        ),
        // Artifacts.
        run(&["artifacts", "ls"], &["listArtifacts"]).table(),
        run(&["artifacts", "get", object], &["getArtifact"]),
        run(
            &["artifacts", "download", object, "--out", &out("object")],
            &["downloadObject"],
        ),
        run(&["artifacts", "destinations"], &["listShareDestinations"]).table(),
        run(
            &[
                "artifacts",
                "share",
                object,
                "--destination",
                "partner-a",
                "--tlp",
                "green",
                "--reason",
                "r",
            ],
            &["getArtifact", "shareArtifact"],
        )
        .yes(),
        run(
            &[
                "artifacts",
                "archive",
                object,
                "--reason",
                "r",
                "--out",
                &out("s.zip"),
            ],
            &["createArtifactArchive", "downloadObject"],
        )
        .yes(),
        // Novelty and disclosures.
        run(&["novelty", "ls"], &["listNoveltyCandidates"]).table(),
        run(&["novelty", "get", CANDIDATE], &["getNoveltyCandidate"]),
        run(
            &["novelty", "example", CANDIDATE, "--out", &out("example")],
            &["getNoveltyCandidate"],
        ),
        run(
            &["novelty", "triage", CANDIDATE, "--label", "triaging"],
            &["getNoveltyCandidate", "triageNoveltyCandidate"],
        ),
        run(&["disclosures", "ls"], &["listDisclosures"]).table(),
        run(&["disclosures", "get", DISCLOSURE], &["getDisclosure"]),
        run(
            &["disclosures", "create", "--body", &disclosure],
            &["createDisclosure"],
        )
        .yes(),
        // Hunt and actors.
        run(&["hunt", "--session", SESSION], &["buildHuntQuery"]),
        run(&["actors", "ls"], &["listActors"]).table(),
        run(&["actors", "get", ACTOR], &["getActor"]).table(),
        run(&["actors", "operations", ACTOR], &["listActorOperations"]).table(),
        run(
            &["actors", "operation", OPERATION],
            &["getClusterOperation"],
        ),
        run(
            &["actors", "merge", ACTOR, "--with", ACTOR2, "--reason", "r"],
            &["getActor", "mergeActors"],
        )
        .yes(),
        run(
            &[
                "actors", "split", ACTOR, "--source", SESSION, "--reason", "r",
            ],
            &["getActor", "splitActor"],
        )
        .yes(),
        run(
            &[
                "actors",
                "pin",
                ACTOR,
                "--a",
                SESSION,
                "--b",
                "203.0.113.6",
                "--mode",
                "together",
                "--reason",
                "r",
            ],
            &["getActor", "pinActorSources"],
        )
        .yes(),
        run(
            &[
                "actors", "annotate", ACTOR, "--name", "crew", "--reason", "r",
            ],
            &["getActor", "updateActor"],
        )
        .yes(),
        run(
            &["actors", "undo", OPERATION, "--reason", "r"],
            &["undoActorOperation"],
        )
        .yes(),
        // Routes and maintenance windows.
        run(&["routes", "ls"], &["listNotificationRoutes"]).table(),
        run(&["routes", "get", ROUTE], &["getNotificationRoute"]),
        run(
            &["routes", "create", "--spec", &route],
            &["createNotificationRoute"],
        )
        .yes(),
        run(
            &["routes", "replace", ROUTE, "--spec", &route],
            &["getNotificationRoute", "replaceNotificationRoute"],
        )
        .yes(),
        run(
            &["routes", "delete", ROUTE],
            &["getNotificationRoute", "deleteNotificationRoute"],
        )
        .yes(),
        run(
            &["routes", "rate-limit", ROUTE, "--max", "5", "--per", "1h"],
            &["getNotificationRoute", "replaceNotificationRoute"],
        )
        .yes(),
        run(
            &["routes", "digest", ROUTE, "--every", "1h"],
            &["getNotificationRoute", "replaceNotificationRoute"],
        )
        .yes(),
        run(&["maintenance", "ls"], &["listMaintenanceWindows"]).table(),
        run(&["maintenance", "get", WINDOW], &["getMaintenanceWindow"]),
        run(
            &["maintenance", "create", "--spec", &window],
            &["createMaintenanceWindow"],
        )
        .yes(),
        run(
            &["maintenance", "replace", WINDOW, "--spec", &window],
            &["getMaintenanceWindow", "replaceMaintenanceWindow"],
        )
        .yes(),
        run(
            &["maintenance", "delete", WINDOW],
            &["getMaintenanceWindow", "deleteMaintenanceWindow"],
        )
        .yes(),
        // Reports.
        run(&["reports", "ls"], &["listReports"]).table(),
        run(&["reports", "get", REPORT], &["getReport"]),
        run(
            &["reports", "create", "--kind", "weekly_soc_digest"],
            &["createReport"],
        ),
        run(
            &["reports", "download", REPORT, "--out", &out("report")],
            &["getReport", "downloadObject"],
        ),
        run(&["reports", "schedules"], &["listReportSchedules"]).table(),
        run(
            &[
                "reports",
                "schedule",
                "--name",
                "n",
                "--kind",
                "weekly_soc_digest",
                "--cadence",
                "daily",
                "--hour",
                "6",
                "--recipient",
                "group:soc",
            ],
            &["createReportSchedule"],
        )
        .yes(),
        run(
            &["reports", "schedule-replace", SCHEDULE, "--spec", &schedule],
            &["listReportSchedules", "replaceReportSchedule"],
        )
        .yes(),
        run(
            &["reports", "schedule-pause", SCHEDULE],
            &["listReportSchedules", "replaceReportSchedule"],
        )
        .yes(),
        run(
            &["reports", "schedule-resume", SCHEDULE],
            &["listReportSchedules", "replaceReportSchedule"],
        )
        .yes(),
        run(
            &["reports", "schedule-delete", SCHEDULE],
            &["listReportSchedules", "deleteReportSchedule"],
        )
        .yes(),
        // Rule drafts.
        run(&["rule-drafts", "ls"], &["listRuleDrafts"]).table(),
        run(&["rule-drafts", "get", DRAFT], &["getRuleDraft"]),
        run(&["rule-drafts", "create", "--spec", &draft], &["draftRule"]),
        run(
            &["rule-drafts", "replace", DRAFT, "--spec", &draft],
            &["getRuleDraft", "replaceRuleDraft"],
        )
        .yes(),
        run(
            &["rule-drafts", "delete", DRAFT],
            &["getRuleDraft", "deleteRuleDraft"],
        )
        .yes(),
        run(
            &["rule-drafts", "test", DRAFT],
            &["getRuleDraft", "testRuleDraft"],
        ),
        run(
            &["rule-drafts", "export", DRAFT],
            &["getRuleDraft", "exportRuleDraft"],
        )
        .yes(),
        run(&["rule-drafts", "job", JOB], &["getDetectionJob"]),
        // Saved searches.
        run(&["searches", "ls"], &["listSavedSearches"]).table(),
        run(&["searches", "get", SEARCH], &["getSavedSearch"]),
        run(
            &["searches", "save", "--name", "n", "-q", "severity:high"],
            &["getListFields", "createSavedSearch"],
        ),
        run(
            &[
                "searches",
                "save",
                "--name",
                "n",
                "-q",
                "severity:high",
                "--shared",
            ],
            &["getListFields", "createSavedSearch"],
        )
        .yes(),
        run(
            &["searches", "update", SEARCH, "--name", "other"],
            &["getSavedSearch", "replaceSavedSearch"],
        ),
        run(
            &["searches", "update", SEARCH, "--shared", "true"],
            &["getSavedSearch", "replaceSavedSearch"],
        )
        .yes(),
        run(
            &["searches", "delete", SEARCH],
            &["getSavedSearch", "deleteSavedSearch"],
        )
        .yes(),
        run(
            &["searches", "run", SEARCH],
            &["getSavedSearch", "getListFields", "searchSessions"],
        ),
        // Administration.
        run(&["admin", "quarantines"], &["listQuarantines"]),
        run(
            &[
                "admin",
                "rebuild-rollups",
                "--from",
                "2026-04-01T00:00:00Z",
                "--to",
                "2026-04-02T00:00:00Z",
                "--reason",
                "redelivery",
            ],
            &["rebuildRollups"],
        )
        .yes(),
        run(&["admin", "api-keys", "ls"], &["listApiKeys"]).table(),
        run(&["admin", "api-keys", "get", KEY_ID], &["getApiKey"]),
        run(
            &[
                "admin", "api-keys", "create", "--name", "ci", "--role", "viewer", "--reveal",
            ],
            &["createApiKey"],
        )
        .yes(),
        run(
            &["admin", "api-keys", "revoke", KEY_ID],
            &["getApiKey", "revokeApiKey"],
        )
        .yes(),
        run(&["admin", "grants", "ls"], &["listGrants"]).table(),
        run(&["admin", "grants", "get", GRANT], &["getGrant"]),
        run(
            &[
                "admin",
                "grants",
                "create",
                "--principal",
                "user:ana",
                "--permission",
                "credentials.cleartext",
                "--reason",
                "case 1",
            ],
            &["createGrant"],
        )
        .yes(),
        run(
            &["admin", "grants", "revoke", GRANT],
            &["getGrant", "revokeGrant"],
        )
        .yes(),
        run(&["admin", "integrations", "ls"], &["listIntegrations"]).table(),
        run(
            &["admin", "integrations", "get", INTEGRATION],
            &["getIntegration"],
        ),
        run(
            &["admin", "integrations", "create", "--spec", &integration],
            &["createIntegration"],
        )
        .yes(),
        run(
            &[
                "admin",
                "integrations",
                "replace",
                INTEGRATION,
                "--spec",
                &integration,
            ],
            &["getIntegration", "replaceIntegration"],
        )
        .yes(),
        run(
            &["admin", "integrations", "delete", INTEGRATION],
            &["getIntegration", "deleteIntegration"],
        )
        .yes(),
        run(&["admin", "retention", "show"], &["getRetention"]),
        run(
            &["admin", "retention", "preview", "--captures-days", "7"],
            &["previewRetention"],
        ),
        run(
            &["admin", "retention", "set", "--captures-days", "7"],
            &["getRetention", "previewRetention", "replaceRetention"],
        )
        .yes(),
    ]
}

/// The command path of every command that has no subcommand.
fn leaves(c: &clap::Command, path: &mut Vec<String>, out: &mut BTreeSet<String>) {
    let mut children = c.get_subcommands().filter(|s| s.get_name() != "help");
    let Some(first) = children.next() else {
        out.insert(path.join(" "));
        return;
    };
    for sub in std::iter::once(first).chain(children) {
        path.push(sub.get_name().to_owned());
        leaves(sub, path, out);
        path.pop();
    }
}

#[test]
fn every_leaf_command_has_a_case() {
    let mut all = BTreeSet::new();
    leaves(&rsh_cli::cli::Cli::command(), &mut Vec::new(), &mut all);
    assert!(all.len() > 100, "only {} commands found", all.len());
    let dir = tempfile::tempdir().expect("dir");
    let names: Vec<String> = cases(&dir).iter().map(Case::name).collect();
    let missing: Vec<&String> = all
        .iter()
        .filter(|leaf| {
            !names
                .iter()
                .any(|n| n == *leaf || n.starts_with(&format!("{leaf} ")))
        })
        .collect();
    assert!(missing.is_empty(), "no case runs: {missing:#?}");
}

/// The cells of the first table of `out`, by column, cut at the header's columns.
#[track_caller]
fn first_row(case: &Case, out: &str) -> Vec<(String, String)> {
    let mut lines = out.lines();
    let header = lines.next().unwrap_or_default();
    let row = lines.next().unwrap_or_default();
    let header: Vec<char> = header.chars().collect();
    let row: Vec<char> = row.chars().collect();
    // A column starts after two spaces or at the start of the line.
    let starts: Vec<usize> = (0..header.len())
        .filter(|&i| {
            header[i] != ' ' && (i == 0 || (i >= 2 && header[i - 1] == ' ' && header[i - 2] == ' '))
        })
        .collect();
    assert!(
        !starts.is_empty() && !row.is_empty(),
        "{}: no table with a row in\n{out}",
        case.name()
    );
    starts
        .iter()
        .enumerate()
        .map(|(k, &from)| {
            let to = starts.get(k + 1).copied().unwrap_or(usize::MAX);
            let cut = |v: &[char]| -> String {
                v.iter()
                    .skip(from)
                    .take(to.saturating_sub(from))
                    .collect::<String>()
                    .trim()
                    .to_owned()
            };
            (cut(&header), cut(&row))
        })
        .collect()
}

#[test]
fn every_command_sends_what_the_contract_says_and_confirms_what_it_should() {
    let s = server();
    let dir = tempfile::tempdir().expect("dir");
    for case in cases(&dir) {
        let go = |yes: bool| -> (Outcome, Vec<Recorded>) {
            let before = s.requests().len();
            let mut r = rsh(&s.url()).args(&case.args).args(["--wide"]);
            if yes {
                r = r.args(["--yes"]);
            }
            let o = r.run();
            (o, s.requests().split_off(before))
        };
        let name = case.name();
        if case.confirm {
            let (o, sent) = go(false);
            assert_eq!(o.code, 2, "{name} without --yes: {}", o.all());
            assert!(o.err.contains("--yes"), "{name}: {}", o.err);
            let changes: Vec<&str> = sent
                .iter()
                .filter(|r| r.is_change())
                .map(Recorded::op)
                .collect();
            assert!(changes.is_empty(), "{name} without --yes sent {changes:?}");
        }
        let (o, sent) = go(case.confirm);
        assert_eq!(o.code, 0, "{name}: {}", o.all());
        o.assert_no_key();
        o.assert_terminal_safe();
        let ops: Vec<&str> = sent.iter().map(Recorded::op).collect();
        assert_eq!(ops, case.ops, "{name}");
        for r in &sent {
            assert!(
                r.violations.is_empty(),
                "{name}: {} {:?}",
                r.op(),
                r.violations
            );
        }
        if case.columns {
            for (column, value) in first_row(&case, &o.out) {
                assert!(
                    value != "-" && !value.is_empty(),
                    "{name}: column {column} is empty although the row has every member of the \
                     contract:\n{}",
                    o.out
                );
            }
        }
    }
    s.assert_valid();
}

// ---------------------------------------------------------------------------------------------
// The same commands, answered with hostile values.
// ---------------------------------------------------------------------------------------------

/// Terminal control sequences, a bidi override, zero-width and line-separator characters.
const HOSTILE: &str = "\u{1b}]0;owned\u{7}\u{9b}2J\u{202e}a\u{200b}b\u{2028}c\r\td";

/// What of an answer is replaced by [`HOSTILE`].
#[derive(Clone, Copy, Debug)]
enum Poison {
    /// Every string, object keys included (an extra member).
    Strings,
    /// Strings, numbers and booleans: a broken API or an intermediary may answer any of them.
    Scalars,
    /// Strings and numbers, except the members a command needs to reach its output (tags,
    /// digests, encoded bytes and states).
    Printed,
}

const NEEDED: &[&str] = &[
    "etag",
    "sha256",
    "data_b64",
    "raw_base64",
    "archive_sha256",
    "state",
    "encoding",
    "revision",
];

fn poison(v: &mut Value, how: Poison) {
    match v {
        Value::String(s) => *s = HOSTILE.to_owned(),
        Value::Number(_) | Value::Bool(_) if !matches!(how, Poison::Strings) => {
            *v = json!(HOSTILE);
        }
        Value::Array(a) => a.iter_mut().for_each(|x| poison(x, how)),
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if !(matches!(how, Poison::Printed) && NEEDED.contains(&k.as_str())) {
                    poison(x, how);
                }
            }
            m.insert(HOSTILE.to_owned(), json!(HOSTILE));
        }
        _ => {}
    }
}

#[test]
fn hostile_values_in_any_answer_never_reach_the_terminal() {
    let dir = tempfile::tempdir().expect("dir");
    let all = cases(&dir);
    let mut preview_printed = false;
    for how in [Poison::Strings, Poison::Scalars, Poison::Printed] {
        let doc = document();
        let s = Server::start(move |r| match answer(&doc, r) {
            Reply::Json(status, mut v, headers) => {
                poison(&mut v, how);
                Reply::Json(status, v, headers)
            }
            other => other,
        });
        let mut succeeded = 0usize;
        for case in &all {
            for format in ["table", "json"] {
                // Downloads of an earlier run must not be in the way.
                for f in std::fs::read_dir(dir.path()).expect("dir").flatten() {
                    let name = f.file_name().to_string_lossy().into_owned();
                    if !case.args.iter().any(|a| a.contains(&name)) {
                        continue;
                    }
                    if !name.ends_with(".json") && !name.ends_with(".yaml") {
                        let _ = std::fs::remove_file(f.path());
                    }
                }
                let o = rsh(&s.url())
                    .args(&case.args)
                    .args(["--yes", "--wide", "-o", format])
                    .run();
                o.assert_no_key();
                o.assert_terminal_safe();
                if o.code == 0 && format == "table" {
                    succeeded += 1;
                    if case.name().starts_with("admin retention preview") {
                        preview_printed |= o.out.contains("Would delete now");
                    }
                }
            }
        }
        // Most commands still get to print something, so the check is not vacuous.
        assert!(
            succeeded * 3 >= all.len(),
            "{how:?}: only {succeeded} of {} commands printed",
            all.len()
        );
        eprintln!("{how:?}: {succeeded} of {} commands succeeded", all.len());
    }
    assert!(preview_printed, "the retention preview printed no sentence");
}

// ---------------------------------------------------------------------------------------------
// What the commands without a behaviour test of their own send.
// ---------------------------------------------------------------------------------------------

/// Runs one command and returns what it sent; every request conforms.
#[track_caller]
fn sent(s: &Server, args: &[&str]) -> Vec<Recorded> {
    let before = s.requests().len();
    let o = rsh(&s.url())
        .args(args.iter().copied())
        .args(["--yes"])
        .run();
    o.expect(0);
    s.assert_valid();
    s.requests().split_off(before)
}

/// The request of `op` among what a command sent.
#[track_caller]
fn of<'a>(requests: &'a [Recorded], op: &str) -> &'a Recorded {
    requests
        .iter()
        .find(|r| r.op() == op)
        .unwrap_or_else(|| panic!("{op} was not sent"))
}

/// The change a command made: its body and, where it has one, its `If-Match`.
#[track_caller]
fn changed(s: &Server, args: &[&str], op: &str, body: Value, if_match: Option<&str>) {
    let requests = sent(s, args);
    let r = of(&requests, op);
    assert_eq!(r.json(), body, "{}", args.join(" "));
    assert_eq!(r.header("if-match"), if_match, "{}", args.join(" "));
}

/// The query of a read, sorted.
#[track_caller]
fn query(s: &Server, args: &[&str], op: &str) -> Vec<(String, String)> {
    let requests = sent(s, args);
    let mut q = of(&requests, op).query.clone();
    q.sort();
    q
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn cases_links_rotations_and_triage_send_what_was_asked() {
    let s = server();
    changed(
        &s,
        &[
            "cases",
            "create",
            "--title",
            "t",
            "--severity",
            "high",
            "--tag",
            "a",
            "--tag",
            "b",
            "--assignee",
            "user:ana",
            "--description",
            "d",
        ],
        "createCase",
        json!({"title": "t", "severity": "high", "tags": ["a", "b"], "assignee": "user:ana",
               "description": "d"}),
        None,
    );
    changed(
        &s,
        &[
            "cases",
            "update",
            CASE,
            "--status",
            "closed",
            "--resolution",
            "done",
        ],
        "updateCase",
        json!({"status": "closed", "resolution": "done"}),
        Some("\"v1\""),
    );
    changed(
        &s,
        &[
            "cases", "add-item", CASE, "--kind", "alert", "--ref", ALERT, "--text", "x",
        ],
        "addCaseItem",
        json!({"kind": "alert", "ref_id": ALERT, "text": "x"}),
        None,
    );
    changed(
        &s,
        &["alerts", "link", ALERT, "--case", CASE],
        "linkAlertToCase",
        json!({"case_id": CASE}),
        Some("\"v1\""),
    );
    changed(
        &s,
        &[
            "decoys",
            "rotate",
            DECOY,
            "--address",
            "198.51.100.11",
            "--address",
            "198.51.100.12",
            "--persona",
            PERSONA,
            "--reason",
            "burned",
            "--sensor-group",
            "eu-west",
            "--exposure",
            "internal",
        ],
        "rotateDecoy",
        json!({"addresses": ["198.51.100.11", "198.51.100.12"], "persona": PERSONA,
               "reason": "burned", "sensor_group": "eu-west", "exposure": "internal"}),
        Some("\"v1\""),
    );
    changed(
        &s,
        &[
            "campaigns",
            "apply",
            "edge",
            "--persona",
            PERSONA,
            "--reason",
            "r",
            "--name-prefix",
            "pre",
            "--vuln-pack",
            "p1",
            "--activate",
        ],
        "applyCampaignTemplate",
        json!({"personas": [PERSONA], "reason": "r", "name_prefix": "pre",
               "vuln_packs": ["p1"], "activate": true}),
        None,
    );
    changed(
        &s,
        &[
            "novelty",
            "triage",
            CANDIDATE,
            "--label",
            "known_variant",
            "--of",
            "CVE-2026-1",
            "--note",
            "n",
        ],
        "triageNoveltyCandidate",
        json!({"label": "known_variant", "of": "CVE-2026-1", "note": "n"}),
        Some("\"v1\""),
    );
    // The entity tag of a miss comes from its row of the list, found by id.
    let requests = sent(
        &s,
        &[
            "misses",
            "close",
            MISS,
            "--resolution",
            "wont_fix",
            "--note",
            "n",
        ],
    );
    assert_eq!(
        of(&requests, "listMisses").query_value("q"),
        Some(format!("id:\"{MISS}\"").as_str())
    );
    let close = of(&requests, "closeMiss");
    assert_eq!(close.json(), json!({"resolution": "wont_fix", "note": "n"}));
    assert_eq!(close.header("if-match"), Some("\"m1\""));
}

#[test]
fn sharing_disclosing_and_schedules_send_what_was_asked() {
    let s = server();
    let dir = tempfile::tempdir().expect("dir");
    let object = sha(OBJECT);
    changed(
        &s,
        &[
            "artifacts",
            "share",
            &object,
            "--destination",
            "partner-a",
            "--tlp",
            "amber",
            "--reason",
            "r",
            "--case",
            CASE,
            "--include-sample",
        ],
        "shareArtifact",
        json!({"destination": "partner-a", "tlp": "amber", "reason": "r", "case_id": CASE,
               "include_sample": true}),
        Some("\"v1\""),
    );
    let request = json!({"title": "t", "product": "p", "protocol": "http", "summary": "s",
        "recipient": "psirt@example.test", "recipient_kind": "vendor", "reason": "r",
        "contact": "soc@example.test", "lab_result": "reproduced",
        "first_seen": "2026-05-01T00:00:00Z"});
    let file = spec(&dir, "disclosure.json", &request.to_string());
    changed(
        &s,
        &["disclosures", "create", "--body", &file],
        "createDisclosure",
        request.clone(),
        None,
    );
    let schedule = json!({"name": "weekly", "kind": "weekly_soc_digest", "cadence": "weekly",
        "hour_utc": 6, "weekday": "monday", "recipients": ["group:soc"]});
    let file = spec(&dir, "schedule.json", &schedule.to_string());
    changed(
        &s,
        &["reports", "schedule-replace", SCHEDULE, "--spec", &file],
        "replaceReportSchedule",
        schedule,
        Some("\"v1\""),
    );
    // Pausing keeps the schedule's own members and turns only `enabled` off.
    let requests = sent(&s, &["reports", "schedule-pause", SCHEDULE]);
    let paused = of(&requests, "replaceReportSchedule").json();
    assert_eq!(paused["enabled"], false, "{paused}");
    assert_eq!(paused["hour_utc"], 7, "{paused}");
    let out = dir.path().join("object");
    let requests = sent(
        &s,
        &[
            "artifacts",
            "download",
            &object,
            "--out",
            &out.display().to_string(),
        ],
    );
    assert!(of(&requests, "downloadObject").path.ends_with(&object));
    assert_eq!(std::fs::read(&out).expect("downloaded"), OBJECT);
}

#[test]
fn reads_send_their_filters_ranges_and_versions() {
    let s = server();
    let dir = tempfile::tempdir().expect("dir");
    let out = dir.path().join("matches.jsonl").display().to_string();
    assert_eq!(
        query(
            &s,
            &[
                "credentials",
                "attempts",
                "-q",
                "severity:high",
                "--limit",
                "5"
            ],
            "listCredentialAttempts"
        ),
        pairs(&[("limit", "5"), ("q", "severity:high")])
    );
    assert_eq!(
        query(
            &s,
            &[
                "credentials",
                "export",
                "--list",
                "matches",
                "--format",
                "jsonl",
                "--limit",
                "5",
                "--out",
                &out,
            ],
            "listDirectoryMatches"
        ),
        pairs(&[("format", "jsonl")])
    );
    assert_eq!(
        query(
            &s,
            &[
                "honeytokens",
                "trips",
                "--from",
                "2026-05-01T00:00:00Z",
                "--to",
                "2026-05-02T00:00:00Z",
            ],
            "listTokenTrips"
        ),
        pairs(&[
            ("from", "2026-05-01T00:00:00Z"),
            ("to", "2026-05-02T00:00:00Z")
        ])
    );
    assert_eq!(
        query(
            &s,
            &["profiles", "scorecard", "nginx", "--version", "1.24"],
            "getFidelityScorecard"
        ),
        pairs(&[("version", "1.24")])
    );
    assert_eq!(
        query(
            &s,
            &["novelty", "ls", "--include-closed"],
            "listNoveltyCandidates"
        ),
        pairs(&[("include_closed", "true")])
    );
    for (args, op, id) in [
        (["sessions", "get", SESSION], "getSession", SESSION),
        (["cases", "get", CASE], "getCase", CASE),
        (["honeytokens", "get", TOKEN], "getHoneytoken", TOKEN),
        (["kill-switch", "get", KILL], "getKillSwitch", KILL),
        (["approvals", "get", APPROVAL], "getApproval", APPROVAL),
        (
            ["exploits", "get", "CVE-2026-1"],
            "getExploit",
            "CVE-2026-1",
        ),
        (
            ["disclosures", "get", DISCLOSURE],
            "getDisclosure",
            DISCLOSURE,
        ),
    ] {
        let requests = sent(&s, &args);
        assert!(of(&requests, op).path.ends_with(id), "{args:?}");
    }
}
