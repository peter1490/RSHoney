//! Detection-rule drafts, saved searches, report schedule changes, analyst operations on actors
//! and artifact archives.
//!
//! Changes that reach other people (replacing, deleting or exporting a rule draft, changing a
//! schedule, saving or changing a shared search, merging actors, building an archive of sample
//! bytes) ask for confirmation (or `--yes`). Creating or testing a rule draft and saving a
//! private search do not. An archive password comes from a prompt or a file and is never an
//! argument.

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::api::download;
use super::curated::{ALERT_COLS, SESSION_COLS};
use super::evidence::{cluster_notes, cluster_table, is_sha256, print_text_block};
use super::manage::{ReplaceTarget, get_view, list_rows, read_spec, replace};
use super::workflows::{Change, change, object};
use super::{
    Call, check_filter_fields, fetch_etag, fetch_list, normalize_etag, print_list, print_object,
    send,
};
use crate::Ctx;
use crate::cli::{
    ActorsCmd, ArchiveArgs, DeleteArgs, ListArgs, ReplaceArgs, ReportsCmd, RuleDraftSpec,
    RuleDraftsCmd, SearchesCmd,
};
use crate::contract::ParamIn;
use crate::credentials::read_secret_file;
use crate::exit::{CliError, Exit};
use crate::files::OutFile;
use crate::output::sanitize::sanitize_clip;
use crate::output::table;

/// Most schedules read to find one.
const MAX_SCHEDULES: usize = 10_000;

/// Columns of `rsh rule-drafts ls`.
const DRAFT_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("name", "/name"),
    ("format", "/format"),
    ("status", "/status"),
    ("severity", "/severity"),
    ("updated", "/updated_at"),
    ("by", "/updated_by"),
];
/// Columns of `rsh searches ls`.
const SEARCH_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("name", "/spec/name"),
    ("list", "/spec/operation_id"),
    ("filter", "/spec/q"),
    ("sort", "/spec/sort"),
    ("shared", "/spec/shared"),
    ("owner", "/meta/created_by"),
];

/// The `DraftSpec` body of `rsh rule-drafts create` options.
fn draft_body(a: RuleDraftSpec) -> Value {
    let source = (a.session.is_some() || !a.cluster.is_empty()).then(|| {
        object(vec![
            ("session", a.session.map(Value::from)),
            ("cluster", (!a.cluster.is_empty()).then(|| json!(a.cluster))),
        ])
    });
    object(vec![
        ("format", a.format.map(Value::from)),
        ("name", a.name.map(Value::from)),
        ("description", a.description.map(Value::from)),
        ("severity", a.severity.map(Value::from)),
        ("source", source),
        ("attack", (!a.attack.is_empty()).then(|| json!(a.attack))),
    ])
}

fn one_line(v: &Value, key: &str) -> String {
    sanitize_clip(v.get(key).and_then(Value::as_str).unwrap_or("?"), 80)
}

/// `rsh rule-drafts`.
pub async fn rule_drafts(ctx: &mut Ctx<'_>, c: RuleDraftsCmd) -> Result<Exit, CliError> {
    match c {
        RuleDraftsCmd::Ls(l) => list_rows(ctx, "listRuleDrafts", &l, DRAFT_COLS, &[]).await,
        RuleDraftsCmd::Get { id, rendered } => {
            if !rendered {
                return get_view(ctx, "getRuleDraft", &id, &|v| table::key_values(v)).await;
            }
            let op = ctx.op("getRuleDraft")?;
            let resp = send(ctx, &Call::new(op).path("id", &id)).await?;
            let v = resp.json()?;
            let text = v.get("rendered").and_then(Value::as_str).ok_or_else(|| {
                CliError::Network("getRuleDraft returned no `rendered`".to_owned())
            })?;
            print_text_block(ctx, text)?;
            Ok(Exit::Success)
        }
        RuleDraftsCmd::Create(a) => {
            let body = match a.spec.clone() {
                Some(spec) => read_spec(ctx, &spec)?,
                None => draft_body(a),
            };
            let op = ctx.op("draftRule")?;
            let resp = send(ctx, &Call::new(op).json(&body)).await?;
            print_object(ctx, &resp, None)?;
            Ok(Exit::Success)
        }
        RuleDraftsCmd::Replace(ReplaceArgs { id, spec, if_match }) => {
            let body = read_spec(ctx, &spec)?;
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "replaceRuleDraft",
                    get_id: "getRuleDraft",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                Some(&body),
                &format!(
                    "replace rule draft {} with `{}`",
                    sanitize_clip(&id, 40),
                    one_line(&body, "name")
                ),
                None,
            )
            .await
        }
        RuleDraftsCmd::Delete(DeleteArgs { id, if_match }) => {
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "deleteRuleDraft",
                    get_id: "getRuleDraft",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                None,
                &format!("delete rule draft {}", sanitize_clip(&id, 40)),
                None,
            )
            .await
        }
        RuleDraftsCmd::Test(DeleteArgs { id, if_match }) => {
            change(
                ctx,
                Change {
                    op: "testRuleDraft",
                    get: "getRuleDraft",
                    key: "id",
                    id: &id,
                    if_match,
                    body: None,
                    confirm: None,
                },
            )
            .await
        }
        RuleDraftsCmd::Export(DeleteArgs { id, if_match }) => {
            let what = format!(
                "export rule draft {} to the rule repository",
                sanitize_clip(&id, 40)
            );
            change(
                ctx,
                Change {
                    op: "exportRuleDraft",
                    get: "getRuleDraft",
                    key: "id",
                    id: &id,
                    if_match,
                    body: None,
                    confirm: Some(what),
                },
            )
            .await
        }
        RuleDraftsCmd::Job { id } => {
            get_view(ctx, "getDetectionJob", &id, &|v| table::key_values(v)).await
        }
    }
}

/// A list operation of the contract a saved search may name: only a `GET` list, so that data
/// stored by another person can never make `rsh` change anything.
fn saved_list(ctx: &Ctx<'_>, id: &str) -> Result<&'static crate::contract::Operation, CliError> {
    let op = ctx.contract.op(id).filter(|o| {
        o.list
            && o.method == "GET"
            && o.params
                .iter()
                .any(|p| p.location == ParamIn::Query && p.name == "q")
    });
    op.ok_or_else(|| {
        CliError::usage(format!(
            "`{}` is not a list that takes a filter",
            sanitize_clip(id, 64)
        ))
    })
}

/// Checks a filter the way a command does, against its grammar and the list's catalog.
async fn check_saved_filter(ctx: &mut Ctx<'_>, operation: &str, q: &str) -> Result<(), CliError> {
    let op = saved_list(ctx, operation)?;
    let mut call = Call::new(op).query("q", q);
    call.user_filter = true;
    call.check(ctx.contract)?;
    check_filter_fields(ctx, &call).await
}

/// The view of a saved search and its entity tag.
async fn read_search(ctx: &mut Ctx<'_>, id: &str) -> Result<(Value, Option<String>), CliError> {
    let op = ctx.op("getSavedSearch")?;
    let resp = send(ctx, &Call::new(op).path("id", id)).await?;
    let v = resp.json()?;
    let tag = resp.etag().or_else(|| {
        v.pointer("/meta/etag")
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    Ok((v, tag))
}

/// `rsh searches`.
pub async fn searches(ctx: &mut Ctx<'_>, c: SearchesCmd) -> Result<Exit, CliError> {
    match c {
        SearchesCmd::Ls(l) => list_rows(ctx, "listSavedSearches", &l, SEARCH_COLS, &[]).await,
        SearchesCmd::Get { id } => {
            get_view(ctx, "getSavedSearch", &id, &|v| table::key_values(v)).await
        }
        SearchesCmd::Save {
            name,
            operation,
            filter,
            sort,
            shared,
        } => {
            check_saved_filter(ctx, &operation, &filter).await?;
            let body = object(vec![
                ("name", Some(Value::from(name))),
                ("operation_id", Some(Value::from(operation))),
                ("q", Some(Value::from(filter))),
                ("sort", sort.map(Value::from)),
                ("shared", shared.then_some(Value::Bool(true))),
            ]);
            let op = ctx.op("createSavedSearch")?;
            let call = Call::new(op).json(&body);
            if shared {
                call.check(ctx.contract)?;
                ctx.confirm("save this search and share it with everyone who has read access")?;
            }
            let resp = send(ctx, &call).await?;
            print_object(ctx, &resp, None)?;
            Ok(Exit::Success)
        }
        SearchesCmd::Update {
            id,
            name,
            filter,
            sort,
            shared,
            if_match,
        } => {
            if name.is_none() && filter.is_none() && sort.is_none() && shared.is_none() {
                return Err(CliError::usage(
                    "nothing to change: give at least one option",
                ));
            }
            let (view, tag) = read_search(ctx, &id).await?;
            let mut spec = view
                .get("spec")
                .and_then(Value::as_object)
                .cloned()
                .ok_or_else(|| {
                    CliError::Network("getSavedSearch returned no specification".to_owned())
                })?;
            // Others see a shared search, so a change to one (or one that shares it) is theirs too.
            let was_shared = spec.get("shared").and_then(Value::as_bool) == Some(true);
            let reaches_others = was_shared || shared == Some(true);
            if let Some(n) = name {
                spec.insert("name".into(), Value::from(n));
            }
            if let Some(q) = filter {
                let operation = spec
                    .get("operation_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                check_saved_filter(ctx, &operation, &q).await?;
                spec.insert("q".into(), Value::from(q));
            }
            if let Some(s) = sort {
                spec.insert("sort".into(), Value::from(s));
            }
            if let Some(s) = shared {
                spec.insert("shared".into(), Value::Bool(s));
            }
            let tag = match if_match {
                Some(t) => normalize_etag(&t),
                None => tag.ok_or_else(|| {
                    CliError::Network("getSavedSearch returned no entity tag".to_owned())
                })?,
            };
            let op = ctx.op("replaceSavedSearch")?;
            let call = Call::new(op)
                .path("id", &id)
                .if_match(Some(&tag))
                .json(&Value::Object(spec));
            if reaches_others {
                call.check(ctx.contract)?;
                ctx.confirm(&format!(
                    "change saved search {}, which other people see",
                    sanitize_clip(&id, 40)
                ))?;
            }
            let resp = send(ctx, &call).await?;
            print_object(ctx, &resp, None)?;
            Ok(Exit::Success)
        }
        SearchesCmd::Delete(DeleteArgs { id, if_match }) => {
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "deleteSavedSearch",
                    get_id: "getSavedSearch",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                None,
                &format!("delete saved search {}", sanitize_clip(&id, 40)),
                None,
            )
            .await
        }
        SearchesCmd::Run {
            id,
            from,
            to,
            limit,
            all,
            max_items,
        } => {
            let (view, _) = read_search(ctx, &id).await?;
            let spec = view.get("spec").cloned().unwrap_or(Value::Null);
            let get = |k: &str| spec.get(k).and_then(Value::as_str).map(str::to_owned);
            let operation = get("operation_id").unwrap_or_default();
            let op = saved_list(ctx, &operation)?;
            let args = ListArgs {
                filter: get("q").filter(|q| !q.is_empty()),
                from,
                to,
                sort: get("sort"),
                limit,
                all,
                max_items,
            };
            let call = Call::new(op).list_args(&args);
            let r = fetch_list(ctx, call, all, max_items).await?;
            let cols = match operation.as_str() {
                "searchSessions" => Some(SESSION_COLS),
                "listAlerts" => Some(ALERT_COLS),
                _ => None,
            };
            print_list(ctx, &r, cols, all)?;
            Ok(Exit::Success)
        }
    }
}

/// A report schedule, found in the list (the API has no read of one), with its entity tag.
async fn find_schedule(ctx: &mut Ctx<'_>, id: &str) -> Result<Map<String, Value>, CliError> {
    let op = ctx.op("listReportSchedules")?;
    let call = Call::new(op).query("limit", "500");
    let r = fetch_list(ctx, call, true, MAX_SCHEDULES).await?;
    r.items
        .iter()
        .filter_map(|raw| serde_json::from_str::<Value>(raw.get()).ok())
        .find(|v| v.get("id").and_then(Value::as_str) == Some(id))
        .and_then(|v| v.as_object().cloned())
        .ok_or_else(|| CliError::local(format!("no report schedule {}", sanitize_clip(id, 64))))
}

fn row_etag(row: &Map<String, Value>) -> Result<String, CliError> {
    row.get("etag")
        .and_then(Value::as_str)
        .filter(|t| t.len() <= 256 && t.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_owned)
        .ok_or_else(|| CliError::Network("the schedule has no entity tag".to_owned()))
}

/// The `NewReportSchedule` body of a schedule as served: the members the contract's body
/// declares.
fn schedule_body(ctx: &Ctx<'_>, row: &Map<String, Value>) -> Result<Map<String, Value>, CliError> {
    let properties = ctx
        .contract
        .schema("NewReportSchedule")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
        .ok_or_else(|| CliError::local("the contract has no `NewReportSchedule`"))?;
    Ok(row
        .iter()
        .filter(|(k, _)| properties.contains_key(k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect())
}

async fn put_schedule(
    ctx: &mut Ctx<'_>,
    id: &str,
    body: &Value,
    tag: &str,
    what: &str,
) -> Result<Exit, CliError> {
    let op = ctx.op("replaceReportSchedule")?;
    let call = Call::new(op).path("id", id).if_match(Some(tag)).json(body);
    call.check(ctx.contract)?;
    ctx.confirm(what)?;
    let resp = send(ctx, &call).await?;
    print_object(ctx, &resp, None)?;
    Ok(Exit::Success)
}

/// The changes of report schedules (`rsh reports schedule-…`).
pub(crate) async fn schedule_changes(ctx: &mut Ctx<'_>, c: ReportsCmd) -> Result<Exit, CliError> {
    match c {
        ReportsCmd::ScheduleReplace(ReplaceArgs { id, spec, if_match }) => {
            let body = read_spec(ctx, &spec)?;
            let tag = match if_match {
                Some(t) => normalize_etag(&t),
                None => row_etag(&find_schedule(ctx, &id).await?)?,
            };
            let what = format!(
                "replace report schedule {} with `{}`",
                sanitize_clip(&id, 40),
                one_line(&body, "name")
            );
            put_schedule(ctx, &id, &body, &tag, &what).await
        }
        ReportsCmd::SchedulePause(a) => set_enabled(ctx, a, false).await,
        ReportsCmd::ScheduleResume(a) => set_enabled(ctx, a, true).await,
        ReportsCmd::ScheduleDelete(DeleteArgs { id, if_match }) => {
            let tag = match if_match {
                Some(t) => normalize_etag(&t),
                None => row_etag(&find_schedule(ctx, &id).await?)?,
            };
            let op = ctx.op("deleteReportSchedule")?;
            let call = Call::new(op).path("id", &id).if_match(Some(&tag));
            call.check(ctx.contract)?;
            ctx.confirm(&format!(
                "delete report schedule {} (its reports stay)",
                sanitize_clip(&id, 40)
            ))?;
            let resp = send(ctx, &call).await?;
            print_object(ctx, &resp, None)?;
            Ok(Exit::Success)
        }
        _ => Err(CliError::usage("not a change of a report schedule")),
    }
}

async fn set_enabled(ctx: &mut Ctx<'_>, a: DeleteArgs, enabled: bool) -> Result<Exit, CliError> {
    let row = find_schedule(ctx, &a.id).await?;
    let tag = match a.if_match {
        Some(t) => normalize_etag(&t),
        None => row_etag(&row)?,
    };
    let mut body = schedule_body(ctx, &row)?;
    body.insert("enabled".into(), Value::Bool(enabled));
    let what = format!(
        "{} report schedule {} (`{}`)",
        if enabled { "resume" } else { "pause" },
        sanitize_clip(&a.id, 40),
        sanitize_clip(body.get("name").and_then(Value::as_str).unwrap_or(""), 80)
    );
    put_schedule(ctx, &a.id, &Value::Object(body), &tag, &what).await
}

/// Sends an analyst change of an actor with its entity tag; the engine may queue it.
async fn actor_change(
    ctx: &mut Ctx<'_>,
    op_id: &str,
    actor: &str,
    if_match: Option<String>,
    body: Value,
    what: String,
) -> Result<Exit, CliError> {
    let op = ctx.op(op_id)?;
    let build = |tag: &str| {
        Call::new(op)
            .path("id", actor)
            .if_match(Some(tag))
            .json(&body)
    };
    build("*").check(ctx.contract)?;
    ctx.confirm(&what)?;
    let tag = match if_match {
        Some(t) => normalize_etag(&t),
        None => fetch_etag(ctx, "getActor", &[("id", actor)]).await?,
    };
    let resp = send(ctx, &build(&tag)).await?;
    if ctx.out.is_json() {
        ctx.out.json_body(&resp.body)?;
        return Ok(Exit::Success);
    }
    let v = resp.json()?;
    if resp.status == 202 {
        ctx.out.table(&cluster_table(&v))?;
        cluster_notes(ctx, &v);
        ctx.out.note(&format!(
            "queued: follow it with `rsh actors operation {}`",
            table::at(&v, "/id")
        ));
        return Ok(Exit::Success);
    }
    print_object(ctx, &resp, None)?;
    Ok(Exit::Success)
}

/// `rsh actors merge|split|pin|annotate`.
pub(crate) async fn actor_changes(ctx: &mut Ctx<'_>, c: ActorsCmd) -> Result<Exit, CliError> {
    match c {
        ActorsCmd::Merge {
            actor,
            with,
            reason,
            if_match,
        } => {
            let what = format!(
                "merge {} actor(s) into {}",
                with.len(),
                sanitize_clip(&actor, 40)
            );
            let body = json!({"actors": with, "reason": reason});
            actor_change(ctx, "mergeActors", &actor, if_match, body, what).await
        }
        ActorsCmd::Split {
            actor,
            sources,
            reason,
            name,
            if_match,
        } => {
            let what = format!(
                "split {} source(s) out of actor {}",
                sources.len(),
                sanitize_clip(&actor, 40)
            );
            let body = object(vec![
                ("sources", Some(json!(sources))),
                ("reason", Some(Value::from(reason))),
                ("name", name.map(Value::from)),
            ]);
            actor_change(ctx, "splitActor", &actor, if_match, body, what).await
        }
        ActorsCmd::Pin {
            actor,
            a,
            b,
            mode,
            reason,
            if_match,
        } => {
            let what = format!(
                "pin {} and {} {} on actor {}",
                sanitize_clip(&a, 60),
                sanitize_clip(&b, 60),
                mode.as_str(),
                sanitize_clip(&actor, 40)
            );
            let body = json!({"a": a, "b": b, "mode": mode.as_str(), "reason": reason});
            actor_change(ctx, "pinActorSources", &actor, if_match, body, what).await
        }
        ActorsCmd::Annotate {
            actor,
            name,
            note,
            reason,
            if_match,
        } => {
            let what = format!("name or annotate actor {}", sanitize_clip(&actor, 40));
            let body = object(vec![
                ("name", name.map(Value::from)),
                ("note", note.map(Value::from)),
                ("reason", Some(Value::from(reason))),
            ]);
            actor_change(ctx, "updateActor", &actor, if_match, body, what).await
        }
        _ => Err(CliError::usage("not a change of an actor")),
    }
}

/// The password of an archive: from a file or typed twice on the terminal, else none (the
/// platform's conventional one).
fn archive_password(
    ctx: &mut Ctx<'_>,
    a: &ArchiveArgs,
) -> Result<Option<Zeroizing<String>>, CliError> {
    if let Some(path) = &a.password_file {
        return read_secret_file(path, "password file")
            .map(Some)
            .map_err(|e| CliError::usage(e.to_string()));
    }
    if !a.ask_password {
        return Ok(None);
    }
    let first = ctx.prompt_secret("Archive password:")?;
    let again = ctx.prompt_secret("Again:")?;
    if first != again {
        return Err(CliError::usage("the two passwords differ"));
    }
    Ok(Some(first))
}

/// `rsh artifacts archive`.
pub async fn archive(ctx: &mut Ctx<'_>, a: ArchiveArgs) -> Result<Exit, CliError> {
    if !is_sha256(&a.sha256) {
        return Err(CliError::usage("expected a lower-case SHA-256"));
    }
    let password = archive_password(ctx, &a)?;
    let body = object(vec![
        ("reason", Some(Value::from(a.reason.clone()))),
        ("encryption", a.encryption.clone().map(Value::from)),
        ("case_id", a.case_id.clone().map(Value::from)),
        (
            "password",
            password.as_ref().map(|p| Value::from(p.as_str())),
        ),
    ]);
    let op = ctx.op("createArtifactArchive")?;
    let call = Call::new(op).path("sha256", &a.sha256).json(&body);
    call.check(ctx.contract)?;
    ctx.confirm(&format!(
        "build an archive of the sample {} (the reason is recorded)",
        a.sha256
    ))?;
    // A path that cannot be written is refused before the archive is made.
    if let Some(out) = &a.out {
        drop(OutFile::create(out, a.force)?);
    }
    let resp = send(ctx, &call).await?;
    print_object(ctx, &resp, None)?;
    let Some(out) = &a.out else {
        return Ok(Exit::Success);
    };
    let job = resp.json()?;
    let status = job.get("status").and_then(Value::as_str).unwrap_or("?");
    let digest = job
        .get("archive_sha256")
        .and_then(Value::as_str)
        .filter(|s| is_sha256(s))
        .map(str::to_owned);
    match digest {
        Some(digest) if status == "ready" => {
            let get = ctx.op("downloadObject")?;
            download(ctx, &Call::new(get).path("sha256", &digest), out, a.force).await?;
            Ok(Exit::Success)
        }
        digest => Err(CliError::local(format!(
            "the archive is not ready to download (status `{}`){}",
            sanitize_clip(status, 24),
            digest
                .map(|d| format!(
                    "; once it is: rsh api downloadObject --path sha256={d} --out PATH"
                ))
                .unwrap_or_default()
        ))),
    }
}
