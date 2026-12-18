//! Curated commands for the SOC and deception workflows (docs/05 §3). Each one is a thin layer
//! over contract operations: the same checks, the same client, the same output rules.
//! Destructive or outward-facing commands ask for confirmation (or `--yes`).

use serde_json::{Map, Value, json};

use super::api::download;
use super::{
    Call, fetch_etag, fetch_list, list_query, normalize_etag, print_list, print_object, send,
};
use crate::Ctx;
use crate::cli::{
    AlertsCmd, ApprovalsCmd, DecoyTarget, DecoysCmd, ExploitsCmd, ExportFormat, FeedsCmd,
    KillSwitchCmd, ListArgs, SessionsCmd,
};
use crate::exit::{CliError, Exit};
use crate::output::table::{self, Table};

/// Columns of `rsh sessions search`.
const SESSION_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("started", "/started_at"),
    ("source", "/source_ip"),
    ("protocol", "/protocol"),
    ("port", "/destination_port"),
    ("decoy", "/decoy_id"),
    ("severity", "/severity"),
    ("stage", "/max_stage"),
    ("vulns", "/vulns"),
    ("txns", "/transaction_count"),
    ("creds", "/credential_count"),
];
/// Columns of `rsh alerts ls`.
const ALERT_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("raised", "/raised_at"),
    ("severity", "/severity"),
    ("status", "/status"),
    ("title", "/title"),
    ("source", "/source_ip"),
    ("decoy", "/decoy_id"),
];
/// Columns of `rsh decoys ls`.
const DECOY_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("name", "/spec/name"),
    ("lifecycle", "/spec/lifecycle"),
    ("exposure", "/spec/exposure"),
    ("addresses", "/spec/addresses"),
    ("sensor group", "/spec/sensor_group"),
    ("persona", "/spec/persona"),
];
/// Columns of `rsh kill-switch ls`.
const KILL_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("scope", "/scope"),
    ("target", "/target"),
    ("state", "/state"),
    ("engaged by", "/engaged_by"),
    ("engaged", "/engaged_at"),
    ("reason", "/reason"),
];
/// Columns of `rsh approvals ls`.
const APPROVAL_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("kind", "/kind"),
    ("object", "/object_id"),
    ("status", "/effective_status"),
    ("requested by", "/requested_by"),
    ("expires", "/expires_at"),
    ("summary", "/summary"),
];
/// Columns of `rsh feeds ls`.
const FEED_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("name", "/name"),
    ("purpose", "/purpose"),
    ("audience", "/audience"),
    ("format", "/format"),
    ("kinds", "/kinds"),
    ("publication", "/effective_publication"),
];
/// Columns of `rsh exploits ls`.
const EXPLOIT_COLS: &[(&str, &str)] = &[
    ("vuln", "/vuln"),
    ("title", "/title"),
    ("products", "/products"),
    ("severity", "/severity"),
    ("sessions", "/sessions"),
    ("sources", "/sources"),
    ("stage", "/max_stage"),
    ("first seen", "/first_seen"),
    ("last seen", "/last_seen"),
];
/// Columns of `rsh exploits exposure`.
const EXPOSURE_COLS: &[(&str, &str)] = &[
    ("asset", "/asset_id"),
    ("hostname", "/hostname"),
    ("addresses", "/addresses"),
    ("product", "/product"),
    ("version", "/version"),
    ("owner", "/owner"),
    ("internet", "/internet_facing"),
    ("assessment", "/assessment"),
];

/// Lists with the given columns (`rsh … ls`).
pub(crate) async fn list_cmd(
    ctx: &mut Ctx<'_>,
    op_id: &str,
    l: &ListArgs,
    cols: &[(&str, &str)],
) -> Result<Exit, CliError> {
    let op = ctx.op(op_id)?;
    let mut call = Call::new(op);
    call.query = list_query(l);
    let r = fetch_list(ctx, call, l.all, l.max_items).await?;
    print_list(ctx, &r, Some(cols), l.all)?;
    Ok(Exit::Success)
}

/// Shows one object (`rsh … get`).
pub(crate) async fn get_cmd(
    ctx: &mut Ctx<'_>,
    op_id: &str,
    key: &str,
    id: &str,
) -> Result<Exit, CliError> {
    let op = ctx.op(op_id)?;
    let resp = send(ctx, &Call::new(op).path(key, id)).await?;
    print_object(ctx, &resp, None)?;
    Ok(Exit::Success)
}

/// `rsh whoami`.
pub async fn whoami(ctx: &mut Ctx<'_>) -> Result<Exit, CliError> {
    let op = ctx.op("whoAmI")?;
    let resp = send(ctx, &Call::new(op)).await?;
    if ctx.out.is_json() {
        ctx.out.json_body(&resp.body)?;
        return Ok(Exit::Success);
    }
    let v = resp.json()?;
    let mut t = Table::new(["field", "value"]);
    for k in ["id", "kind", "display_name", "email", "roles", "expires_at"] {
        t.row(vec![k.to_owned(), table::at(&v, &format!("/{k}"))]);
    }
    ctx.out.table(&t)?;
    let perms = v
        .get("permissions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !perms.is_empty() {
        ctx.out.line("")?;
        ctx.out.table(&table::columns(
            &perms,
            &[("permission", "/permission"), ("mode", "/mode")],
        ))?;
    }
    let grants = v
        .get("grants")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !grants.is_empty() {
        ctx.out.line("")?;
        ctx.out.table(&table::columns(
            &grants,
            &[
                ("grant", "/id"),
                ("permission", "/permission"),
                ("expires", "/expires_at"),
            ],
        ))?;
    }
    Ok(Exit::Success)
}

/// `rsh sessions`.
pub async fn sessions(ctx: &mut Ctx<'_>, c: SessionsCmd) -> Result<Exit, CliError> {
    match c {
        SessionsCmd::Search(l) => list_cmd(ctx, "searchSessions", &l, SESSION_COLS).await,
        SessionsCmd::Get { id } => get_cmd(ctx, "getSession", "id", &id).await,
        SessionsCmd::Custody { id } => super::evidence::custody(ctx, &id).await,
        SessionsCmd::Lab {
            id,
            reference,
            out,
            force,
        } => super::evidence::lab(ctx, &id, reference, out.as_deref(), force).await,
        SessionsCmd::Export {
            list,
            format,
            out,
            force,
        } => {
            let op = ctx.op("searchSessions")?;
            let mut call = Call::new(op);
            call.query = list_query(&list);
            call.query.retain(|(k, _)| k != "limit");
            let f = match format {
                ExportFormat::Csv => "csv",
                ExportFormat::Jsonl => "jsonl",
            };
            call = call.query("format", f);
            download(ctx, &call, &out, force).await?;
            Ok(Exit::Success)
        }
    }
}

/// `rsh alerts`.
pub async fn alerts(ctx: &mut Ctx<'_>, c: AlertsCmd) -> Result<Exit, CliError> {
    match c {
        AlertsCmd::Ls(l) => list_cmd(ctx, "listAlerts", &l, ALERT_COLS).await,
        AlertsCmd::Get { id } => get_cmd(ctx, "getAlert", "id", &id).await,
        AlertsCmd::Ack { id, if_match } => {
            let tag = match if_match {
                Some(t) => normalize_etag(&t),
                None => fetch_etag(ctx, "getAlert", &[("id", &id)]).await?,
            };
            let op = ctx.op("acknowledgeAlert")?;
            let resp = send(ctx, &Call::new(op).path("id", &id).if_match(Some(&tag))).await?;
            print_object(ctx, &resp, None)?;
            Ok(Exit::Success)
        }
        AlertsCmd::Link {
            id,
            case_id,
            if_match,
        } => {
            super::workflows::change(
                ctx,
                super::workflows::Change {
                    op: "linkAlertToCase",
                    get: "getAlert",
                    key: "id",
                    id: &id,
                    if_match,
                    body: Some(json!({"case_id": case_id})),
                    confirm: None,
                },
            )
            .await
        }
        AlertsCmd::Close {
            id,
            reason,
            comment,
            if_match,
        } => {
            let op = ctx.op("closeAlert")?;
            let body = json!({"reason": reason, "comment": comment});
            // Check the body before reading the alert: a bad reason costs no request.
            Call::new(op)
                .path("id", &id)
                .if_match(Some("*"))
                .json(&body)
                .check(ctx.contract)?;
            let tag = match if_match {
                Some(t) => normalize_etag(&t),
                None => fetch_etag(ctx, "getAlert", &[("id", &id)]).await?,
            };
            let resp = send(
                ctx,
                &Call::new(op)
                    .path("id", &id)
                    .if_match(Some(&tag))
                    .json(&body),
            )
            .await?;
            print_object(ctx, &resp, None)?;
            Ok(Exit::Success)
        }
    }
}

async fn lifecycle(
    ctx: &mut Ctx<'_>,
    t: DecoyTarget,
    state: &str,
    verb: &str,
) -> Result<Exit, CliError> {
    let op = ctx.op("setDecoyLifecycle")?;
    let body = json!({"state": state});
    Call::new(op)
        .path("id", &t.id)
        .if_match(Some("*"))
        .json(&body)
        .check(ctx.contract)?;
    ctx.confirm(&format!("{verb} decoy {}", t.id))?;
    let tag = match t.if_match {
        Some(x) => normalize_etag(&x),
        None => fetch_etag(ctx, "getDecoy", &[("id", &t.id)]).await?,
    };
    let resp = send(
        ctx,
        &Call::new(op)
            .path("id", &t.id)
            .if_match(Some(&tag))
            .json(&body),
    )
    .await?;
    print_object(ctx, &resp, Some(&decoy_table))?;
    Ok(Exit::Success)
}

fn decoy_table(v: &Value) -> Table {
    let view = v.get("decoy").unwrap_or(v);
    let mut t = Table::new(["field", "value"]);
    t.row(vec!["id".into(), table::at(view, "/id")]);
    if let Some(Value::Object(spec)) = view.get("spec") {
        for (k, x) in spec {
            t.row(vec![k.clone(), table::cell(Some(x))]);
        }
    }
    t.row(vec!["revision".into(), table::at(view, "/meta/revision")]);
    t.row(vec!["etag".into(), table::at(view, "/meta/etag")]);
    if let Some(p) = v.get("publication_error").filter(|p| !p.is_null()) {
        t.row(vec!["publication error".into(), table::cell(Some(p))]);
    }
    t
}

/// `rsh decoys`.
pub async fn decoys(ctx: &mut Ctx<'_>, c: DecoysCmd) -> Result<Exit, CliError> {
    match c {
        DecoysCmd::Ls(l) => list_cmd(ctx, "listDecoys", &l, DECOY_COLS).await,
        DecoysCmd::Get { id } => {
            let op = ctx.op("getDecoy")?;
            let resp = send(ctx, &Call::new(op).path("id", &id)).await?;
            print_object(ctx, &resp, Some(&decoy_table))?;
            Ok(Exit::Success)
        }
        DecoysCmd::Deploy(t) => lifecycle(ctx, t, "active", "deploy (activate)").await,
        DecoysCmd::Pause(t) => lifecycle(ctx, t, "paused", "pause").await,
        DecoysCmd::Retire(t) => lifecycle(ctx, t, "retired", "retire").await,
        DecoysCmd::Rotate {
            id,
            addresses,
            persona,
            reason,
            sensor_group,
            exposure,
            if_match,
        } => {
            let op = ctx.op("rotateDecoy")?;
            let mut body = Map::new();
            body.insert("addresses".into(), json!(addresses));
            body.insert("persona".into(), json!(persona));
            body.insert("reason".into(), json!(reason));
            if let Some(g) = sensor_group {
                body.insert("sensor_group".into(), json!(g));
            }
            if let Some(e) = exposure {
                body.insert("exposure".into(), json!(e));
            }
            let body = Value::Object(body);
            Call::new(op)
                .path("id", &id)
                .if_match(Some("*"))
                .json(&body)
                .check(ctx.contract)?;
            ctx.confirm(&format!(
                "rotate decoy {id} to new addresses and persona {persona}"
            ))?;
            let tag = match if_match {
                Some(x) => normalize_etag(&x),
                None => fetch_etag(ctx, "getDecoy", &[("id", &id)]).await?,
            };
            let resp = send(
                ctx,
                &Call::new(op)
                    .path("id", &id)
                    .if_match(Some(&tag))
                    .json(&body),
            )
            .await?;
            print_object(ctx, &resp, Some(&decoy_table))?;
            Ok(Exit::Success)
        }
    }
}

/// `rsh kill-switch`.
pub async fn kill_switch(ctx: &mut Ctx<'_>, c: KillSwitchCmd) -> Result<Exit, CliError> {
    match c {
        KillSwitchCmd::Ls(l) => list_cmd(ctx, "listKillSwitches", &l, KILL_COLS).await,
        KillSwitchCmd::Get { id } => get_cmd(ctx, "getKillSwitch", "id", &id).await,
        KillSwitchCmd::Engage {
            scope,
            target,
            reason,
        } => {
            let op = ctx.op("engageKillSwitch")?;
            let mut body = Map::new();
            body.insert("scope".into(), json!(scope));
            body.insert("reason".into(), json!(reason));
            if let Some(t) = &target {
                body.insert("target".into(), json!(t));
            }
            let call = Call::new(op).json(&Value::Object(body));
            call.check(ctx.contract)?;
            let what = match &target {
                Some(t) => format!("engage a `{scope}` kill switch on {t}"),
                None => format!("engage a `{scope}` kill switch"),
            };
            ctx.confirm(&what)?;
            let resp = send(ctx, &call).await?;
            print_object(ctx, &resp, None)?;
            Ok(Exit::Success)
        }
    }
}

/// `rsh approvals`.
pub async fn approvals(ctx: &mut Ctx<'_>, c: ApprovalsCmd) -> Result<Exit, CliError> {
    match c {
        ApprovalsCmd::Ls(l) => list_cmd(ctx, "listApprovals", &l, APPROVAL_COLS).await,
        ApprovalsCmd::Get { id } => get_cmd(ctx, "getApproval", "id", &id).await,
        ApprovalsCmd::Request {
            kind,
            object,
            change,
            reason,
            ttl,
        } => {
            let op = ctx.op("createApproval")?;
            let mut body = Map::new();
            body.insert("kind".into(), json!(kind));
            body.insert("object_id".into(), json!(object));
            body.insert("reason".into(), json!(reason));
            if let Some(spec) = change {
                let bytes = ctx.read_input(&spec)?;
                let v: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| CliError::usage(format!("--change is not JSON: {e}")))?;
                body.insert("change".into(), v);
            }
            if let Some(t) = ttl {
                body.insert("ttl_seconds".into(), json!(t));
            }
            let call = Call::new(op).json(&Value::Object(body));
            call.check(ctx.contract)?;
            ctx.confirm(&format!("request a two-person `{kind}` change of {object}"))?;
            let resp = send(ctx, &call).await?;
            print_object(ctx, &resp, None)?;
            if let Ok(v) = resp.json()
                && let Some(id) = v.get("id").and_then(Value::as_str)
            {
                ctx.out.note(&format!(
                    "filed {id}: a second person approves it (`rsh approvals approve {id}`), then you \
                     execute it (`rsh approvals execute {id}`)"
                ));
            }
            Ok(Exit::Success)
        }
        ApprovalsCmd::Approve { id, comment } => {
            decide(ctx, "approveApproval", "approve", &id, comment).await
        }
        ApprovalsCmd::Reject { id, comment } => {
            decide(ctx, "rejectApproval", "reject", &id, comment).await
        }
        ApprovalsCmd::Execute { id } => {
            let op = ctx.op("executeApproval")?;
            let call = Call::new(op).path("id", &id);
            call.check(ctx.contract)?;
            ctx.confirm(&format!("execute approved request {id}"))?;
            let resp = send(ctx, &call).await?;
            print_object(ctx, &resp, None)?;
            Ok(Exit::Success)
        }
    }
}

async fn decide(
    ctx: &mut Ctx<'_>,
    op_id: &str,
    verb: &str,
    id: &str,
    comment: Option<String>,
) -> Result<Exit, CliError> {
    let op = ctx.op(op_id)?;
    let call = Call::new(op)
        .path("id", id)
        .json(&json!({"comment": comment}));
    call.check(ctx.contract)?;
    ctx.confirm(&format!("{verb} request {id}"))?;
    let resp = send(ctx, &call).await?;
    print_object(ctx, &resp, None)?;
    Ok(Exit::Success)
}

/// `rsh feeds`.
pub async fn feeds(ctx: &mut Ctx<'_>, c: FeedsCmd) -> Result<Exit, CliError> {
    match c {
        FeedsCmd::Ls(l) => list_cmd(ctx, "listFeeds", &l, FEED_COLS).await,
        FeedsCmd::Add { feed, entries } => {
            let op = ctx.op("addFeedEntries")?;
            let bytes = ctx.read_input(&entries)?;
            let v: Value = serde_json::from_slice(&bytes)
                .map_err(|e| CliError::usage(format!("--entries is not JSON: {e}")))?;
            let body = match v {
                Value::Array(a) => json!({"entries": a}),
                other => other,
            };
            let n = body
                .get("entries")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let call = Call::new(op).path("id", &feed).json(&body);
            call.check(ctx.contract)?;
            ctx.confirm(&format!("publish {n} entries to feed {feed}"))?;
            let resp = send(ctx, &call).await?;
            if ctx.out.is_json() {
                ctx.out.json_body(&resp.body)?;
                return Ok(Exit::Success);
            }
            let r = resp.json()?;
            let accepted = r
                .get("accepted")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let rejected = r
                .get("rejected")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            ctx.out.note(&format!(
                "accepted {accepted}, rejected {}, feed now holds {}",
                rejected.len(),
                table::at(&r, "/entry_count")
            ));
            if !rejected.is_empty() {
                ctx.out.table(&table::columns(
                    &rejected,
                    &[
                        ("index", "/index"),
                        ("key", "/key"),
                        ("reason", "/reason"),
                        ("detail", "/detail"),
                    ],
                ))?;
            }
            Ok(Exit::Success)
        }
    }
}

/// The affected versions of an `AffectedProduct`: OSV-style ranges joined by `;` (`every
/// version` when none is listed).
fn version_ranges(p: &Value) -> String {
    let ranges = p
        .get("ranges")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if ranges.is_empty() {
        return "every version".to_owned();
    }
    ranges
        .iter()
        .map(|r| {
            let mut parts: Vec<String> = Vec::new();
            if let Some(i) = r.get("introduced").and_then(Value::as_str) {
                parts.push(format!(">={i}"));
            }
            if let Some(f) = r.get("fixed").and_then(Value::as_str) {
                parts.push(format!("<{f}"));
            }
            if let Some(l) = r.get("last_affected").and_then(Value::as_str) {
                parts.push(format!("<={l}"));
            }
            if parts.is_empty() {
                "every version".to_owned()
            } else {
                parts.join(" ")
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// `rsh exploits`.
pub async fn exploits(ctx: &mut Ctx<'_>, c: ExploitsCmd) -> Result<Exit, CliError> {
    match c {
        ExploitsCmd::Ls(l) => list_cmd(ctx, "listExploits", &l, EXPLOIT_COLS).await,
        ExploitsCmd::Get { vuln } => {
            let op = ctx.op("getExploit")?;
            let resp = send(ctx, &Call::new(op).path("vuln", &vuln)).await?;
            if ctx.out.is_json() {
                ctx.out.json_body(&resp.body)?;
                return Ok(Exit::Success);
            }
            let v = resp.json()?;
            let mut t = Table::new(["field", "value"]);
            if let Value::Object(m) = &v {
                for (k, x) in m {
                    if k != "affected" {
                        t.row(vec![k.clone(), table::cell(Some(x))]);
                    }
                }
            }
            ctx.out.table(&t)?;
            let affected = v
                .get("affected")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if !affected.is_empty() {
                let mut a = Table::new(["vendor", "product", "affected versions"]);
                for p in &affected {
                    a.row(vec![
                        table::at(p, "/vendor"),
                        table::at(p, "/product"),
                        version_ranges(p),
                    ]);
                }
                ctx.out.line("")?;
                ctx.out.table(&a)?;
            }
            Ok(Exit::Success)
        }
        ExploitsCmd::Exposure { vuln } => {
            let op = ctx.op("getExposure")?;
            let resp = send(ctx, &Call::new(op).path("vuln", &vuln)).await?;
            if ctx.out.is_json() {
                ctx.out.json_body(&resp.body)?;
                return Ok(Exit::Success);
            }
            let v = resp.json()?;
            let assets = v
                .get("assets")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            ctx.out.table(&table::columns(&assets, EXPOSURE_COLS))?;
            ctx.out.note(&format!(
                "{}: {} affected, {} unknown{}",
                table::at(&v, "/vuln"),
                table::at(&v, "/affected"),
                table::at(&v, "/affected_unknown"),
                if v.get("truncated").and_then(Value::as_bool) == Some(true) {
                    " (list truncated by the API)"
                } else {
                    ""
                }
            ));
            Ok(Exit::Success)
        }
    }
}
