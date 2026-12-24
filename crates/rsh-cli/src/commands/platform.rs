//! Administration of the platform: API keys, named grants, integrations and retention
//! (`rsh admin …`).
//!
//! Secrets never travel on the command line: an integration's secrets are read from files or
//! stdin, and the token of a new API key, shown once by the API, goes to a new 0600 file or to
//! stdout only on request. Every change asks for confirmation (or `--yes`).

use serde_json::{Map, Value, json};

use super::manage::{ReplaceTarget, get_view, list_rows, replace};
use super::workflows::object;
use super::{Call, fetch_etag, normalize_etag, print_object, send};
use crate::Ctx;
use crate::cli::{
    ApiKeysCmd, DeleteArgs, GrantsCmd, IntegrationSpecArgs, IntegrationsCmd, RetentionCmd,
    RetentionPeriods, RetentionSet,
};
use crate::credentials::{chomp, read_secret_file};
use crate::exit::{CliError, Exit};
use crate::files::OutFile;
use crate::output::OutputFormat;
use crate::output::sanitize::{sanitize, sanitize_clip};
use crate::output::table::{self, Table};

/// `rsh admin api-keys`.
pub async fn api_keys(ctx: &mut Ctx<'_>, c: ApiKeysCmd) -> Result<Exit, CliError> {
    const COLS: &[(&str, &str)] = &[
        ("id", "/id"),
        ("name", "/name"),
        ("owner", "/owner"),
        ("roles", "/roles"),
        ("state", "/state"),
        ("expires", "/expires_at"),
        ("last used", "/last_used_at"),
    ];
    match c {
        ApiKeysCmd::Ls(l) => list_rows(ctx, "listApiKeys", &l, COLS, &[]).await,
        ApiKeysCmd::Get { id } => get_view(ctx, "getApiKey", &id, &|v| table::key_values(v)).await,
        ApiKeysCmd::Create {
            name,
            roles,
            description,
            expires_at,
            secret,
        } => {
            if secret.out.is_none() && !secret.reveal {
                return Err(CliError::usage(
                    "the token is shown once: name a new file with --out PATH (it can then be \
                     used as --api-key-file), or pass --reveal to print it",
                ));
            }
            let body = object(vec![
                ("name", Some(Value::from(name.clone()))),
                ("roles", Some(json!(roles))),
                ("description", description.map(Value::from)),
                ("expires_at", expires_at.map(Value::from)),
            ]);
            let op = ctx.op("createApiKey")?;
            let call = Call::new(op).json(&body);
            call.check(ctx.contract)?;
            ctx.confirm(&format!(
                "create the API key `{}` with roles {}",
                sanitize_clip(&name, 64),
                sanitize_clip(&roles.join(", "), 120)
            ))?;
            // The file is created first: a path that cannot be written must not lose a token.
            let file = match &secret.out {
                Some(p) => Some(OutFile::create(p, secret.force)?),
                None => None,
            };
            let resp = send(ctx, &call).await?;
            let mut answer = resp.json()?;
            let token = answer
                .get("token")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| CliError::Network("createApiKey returned no `token`".to_owned()))?;
            if let Some(mut file) = file {
                file.write_all(token.as_bytes())?;
                file.write_all(b"\n")?;
                let path = file.commit()?;
                if let Some(o) = answer.as_object_mut() {
                    o.remove("token");
                }
                show(ctx, &answer)?;
                ctx.out.note(&format!(
                    "the token was written to {} (mode 0600); it is not shown again",
                    sanitize(&path.display().to_string())
                ));
            } else {
                // --reveal: the answer, once, on stdout.
                ctx.out.line(
                    &crate::output::json::reencode(&resp.body, true)
                        .map_err(|e| CliError::Network(e.to_string()))?,
                )?;
            }
            Ok(Exit::Success)
        }
        ApiKeysCmd::Revoke(DeleteArgs { id, if_match }) => {
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "revokeApiKey",
                    get_id: "getApiKey",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                None,
                &format!("revoke the API key {}", sanitize_clip(&id, 40)),
                None,
            )
            .await
        }
    }
}

/// Prints an object the API did not send as it stands (a member was taken out).
fn show(ctx: &mut Ctx<'_>, v: &Value) -> Result<(), CliError> {
    if ctx.out.is_json() {
        ctx.out.json_value(v)
    } else {
        ctx.out.table(&table::key_values(v))?;
        Ok(())
    }
}

/// `rsh admin grants`.
pub async fn grants(ctx: &mut Ctx<'_>, c: GrantsCmd) -> Result<Exit, CliError> {
    const COLS: &[(&str, &str)] = &[
        ("id", "/id"),
        ("principal", "/principal"),
        ("permission", "/permission"),
        ("state", "/state"),
        ("expires", "/expires_at"),
        ("by", "/created_by"),
        ("reason", "/reason"),
    ];
    match c {
        GrantsCmd::Ls(l) => list_rows(ctx, "listGrants", &l, COLS, &[]).await,
        GrantsCmd::Get { id } => get_view(ctx, "getGrant", &id, &|v| table::key_values(v)).await,
        GrantsCmd::Create {
            principal,
            permission,
            reason,
            expires_at,
        } => {
            let body = object(vec![
                ("principal", Some(Value::from(principal.clone()))),
                ("permission", Some(Value::from(permission.clone()))),
                ("reason", Some(Value::from(reason))),
                ("expires_at", expires_at.map(Value::from)),
            ]);
            super::manage::create(
                ctx,
                "createGrant",
                &body,
                &format!(
                    "grant {} to {}",
                    sanitize_clip(&permission, 40),
                    sanitize_clip(&principal, 80)
                ),
                None,
            )
            .await?;
            Ok(Exit::Success)
        }
        GrantsCmd::Revoke(DeleteArgs { id, if_match }) => {
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "revokeGrant",
                    get_id: "getGrant",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                None,
                &format!("revoke the grant {}", sanitize_clip(&id, 40)),
                None,
            )
            .await
        }
    }
}

/// The body of `integrations create|replace`: the specification with the secrets read from
/// files or stdin, and `null` for those removed.
fn integration_body(
    ctx: &mut Ctx<'_>,
    a: &IntegrationSpecArgs,
    remove: &[String],
) -> Result<Value, CliError> {
    let mut stdin_used = a.spec == "-";
    let spec = ctx.read_input(&a.spec)?;
    let mut body: Map<String, Value> = serde_json::from_slice(&spec)
        .map_err(|e| CliError::usage(format!("--spec is not a JSON object: {e}")))?;
    let mut secrets: Map<String, Value> = match body.remove("secrets") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m,
        Some(_) => {
            return Err(CliError::usage(
                "`secrets` of the specification is not an object",
            ));
        }
    };
    let name_ok = |n: &str| {
        !n.is_empty() && n.len() <= 128 && n.bytes().all(|b| b.is_ascii_graphic() && b != b'=')
    };
    for given in &a.secrets {
        let Some((name, source)) = given.split_once('=') else {
            return Err(CliError::usage(
                "--secret expects NAME=@FILE or NAME=- (a secret is never an argument)",
            ));
        };
        if !name_ok(name) {
            return Err(CliError::usage("--secret: the name is not usable"));
        }
        if secrets.contains_key(name) {
            return Err(CliError::usage(format!(
                "the secret `{}` is given twice",
                sanitize_clip(name, 40)
            )));
        }
        let value = if source == "-" {
            if stdin_used {
                return Err(CliError::usage("standard input can be read only once"));
            }
            stdin_used = true;
            let bytes = zeroize::Zeroizing::new(ctx.read_input("-")?);
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| CliError::usage("a secret must be text (UTF-8)"))?;
            zeroize::Zeroizing::new(chomp(text).to_owned())
        } else if let Some(path) = source.strip_prefix('@') {
            read_secret_file(std::path::Path::new(path), "secret file")
                .map_err(|e| CliError::usage(e.to_string()))?
        } else {
            return Err(CliError::usage(
                "--secret expects NAME=@FILE or NAME=- (a secret is never an argument)",
            ));
        };
        if value.is_empty() {
            return Err(CliError::usage(format!(
                "the secret `{}` is empty",
                sanitize_clip(name, 40)
            )));
        }
        secrets.insert(name.to_owned(), Value::from(value.as_str()));
    }
    for name in remove {
        if !name_ok(name) || secrets.contains_key(name) {
            return Err(CliError::usage(format!(
                "--remove-secret `{}`: not usable, or also being set",
                sanitize_clip(name, 40)
            )));
        }
        secrets.insert(name.clone(), Value::Null);
    }
    if !secrets.is_empty() {
        body.insert("secrets".to_owned(), Value::Object(secrets));
    }
    Ok(Value::Object(body))
}

/// The name, kind and endpoint of an integration body, for a confirmation.
fn integration_summary(body: &Value) -> String {
    let get = |k: &str| sanitize_clip(body.get(k).and_then(Value::as_str).unwrap_or("?"), 120);
    let endpoint = match body.get("endpoint").and_then(Value::as_str) {
        Some(e) => format!(" sending to {}", sanitize_clip(e, 200)),
        None => String::new(),
    };
    format!(
        "the {} integration `{}`{endpoint}",
        get("kind"),
        get("name")
    )
}

/// `rsh admin integrations`.
pub async fn integrations(ctx: &mut Ctx<'_>, c: IntegrationsCmd) -> Result<Exit, CliError> {
    const COLS: &[(&str, &str)] = &[
        ("id", "/id"),
        ("name", "/name"),
        ("kind", "/kind"),
        ("endpoint", "/endpoint"),
        ("enabled", "/enabled"),
        ("audit", "/forward_audit"),
        ("secrets", "/secrets"),
    ];
    match c {
        IntegrationsCmd::Ls(l) => list_rows(ctx, "listIntegrations", &l, COLS, &[]).await,
        IntegrationsCmd::Get { id } => {
            get_view(ctx, "getIntegration", &id, &|v| table::key_values(v)).await
        }
        IntegrationsCmd::Create(a) => {
            let body = integration_body(ctx, &a, &[])?;
            let what = format!("add {}", integration_summary(&body));
            super::manage::create(ctx, "createIntegration", &body, &what, None).await?;
            Ok(Exit::Success)
        }
        IntegrationsCmd::Replace {
            id,
            spec,
            remove_secrets,
            if_match,
        } => {
            let body = integration_body(ctx, &spec, &remove_secrets)?;
            let what = format!(
                "replace integration {} with {}",
                sanitize_clip(&id, 40),
                integration_summary(&body)
            );
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "replaceIntegration",
                    get_id: "getIntegration",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                Some(&body),
                &what,
                None,
            )
            .await
        }
        IntegrationsCmd::Delete(DeleteArgs { id, if_match }) => {
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "deleteIntegration",
                    get_id: "getIntegration",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                None,
                &format!("delete integration {}", sanitize_clip(&id, 40)),
                None,
            )
            .await
        }
    }
}

/// Settings a preview counts (the query parameters of `previewRetention`).
const PREVIEWABLE: [&str; 5] = [
    "captures_days",
    "case_legal_days",
    "credentials_days",
    "events_total_days",
    "internal_events_days",
];

/// A retention preview: what the settings would delete now.
async fn preview(ctx: &mut Ctx<'_>, periods: &[(String, u64)]) -> Result<Value, CliError> {
    let op = ctx.op("previewRetention")?;
    let mut call = Call::new(op);
    for (k, v) in periods {
        call = call.query(k, &v.to_string());
    }
    let resp = send(ctx, &call).await?;
    Ok(resp.json()?)
}

/// The counts of a preview as a phrase.
fn would_delete(v: &Value) -> String {
    let n = |k: &str| table::at(v, &format!("/would_delete/{k}"));
    let more = if v.pointer("/would_delete/more").and_then(Value::as_bool) == Some(true) {
        " (and more)"
    } else {
        ""
    };
    format!(
        "{} capture(s), {} event(s) and {} credential record(s){more}",
        n("captures"),
        n("events"),
        n("credential_records")
    )
}

fn retention_table(v: &Value) -> Table {
    let mut t = Table::new(["setting", "value", "floor"]);
    let floors = v.get("floors").cloned().unwrap_or(Value::Null);
    if let Some(Value::Object(s)) = v.get("settings") {
        for (k, x) in s {
            t.row(vec![
                k.clone(),
                table::cell(Some(x)),
                table::cell(floors.get(k)),
            ]);
        }
    }
    t.row(vec![
        "revision".into(),
        table::at(v, "/revision"),
        "-".into(),
    ]);
    t.row(vec![
        "enforced".into(),
        table::at(v, "/enforced"),
        "-".into(),
    ]);
    t.row(vec!["etag".into(), table::at(v, "/etag"), "-".into()]);
    t
}

/// `rsh admin retention`.
pub async fn retention(ctx: &mut Ctx<'_>, c: RetentionCmd) -> Result<Exit, CliError> {
    match c {
        RetentionCmd::Show => {
            let op = ctx.op("getRetention")?;
            let resp = send(ctx, &Call::new(op)).await?;
            print_object(ctx, &resp, Some(&retention_table))?;
            Ok(Exit::Success)
        }
        RetentionCmd::Preview(RetentionPeriods {
            events_total_days,
            captures_days,
            credentials_days,
            internal_events_days,
            case_legal_days,
        }) => {
            let periods: Vec<(String, u64)> = [
                ("events_total_days", events_total_days),
                ("captures_days", captures_days),
                ("credentials_days", credentials_days),
                ("internal_events_days", internal_events_days),
                ("case_legal_days", case_legal_days),
            ]
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k.to_owned(), u64::from(v))))
            .collect();
            let v = preview(ctx, &periods).await?;
            if ctx.out.format == OutputFormat::Table {
                // `line` writes its text as it is, and the counts are the API's values.
                ctx.out.line(&sanitize(&format!(
                    "Would delete now: {}.",
                    would_delete(&v)
                )))?;
                if let Some(Value::Array(list)) = v.get("not_covered") {
                    for x in list {
                        ctx.out.note(&format!(
                            "not covered: {} ({})",
                            table::at(x, "/what"),
                            table::at(x, "/reason")
                        ));
                    }
                }
            } else {
                ctx.out.json_value(&v)?;
            }
            Ok(Exit::Success)
        }
        RetentionCmd::Set(a) => set_retention(ctx, a).await,
    }
}

/// `rsh admin retention set`: only the options given change.
async fn set_retention(ctx: &mut Ctx<'_>, a: RetentionSet) -> Result<Exit, CliError> {
    let get = ctx.op("getRetention")?;
    let resp = send(ctx, &Call::new(get)).await?;
    let view = resp.json()?;
    let current = view
        .get("settings")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| CliError::Network("getRetention returned no settings".to_owned()))?;
    let next: Map<String, Value> = match &a.spec {
        Some(spec) => {
            let bytes = ctx.read_input(spec)?;
            serde_json::from_slice(&bytes)
                .map_err(|e| CliError::usage(format!("--spec is not a JSON object: {e}")))?
        }
        None => {
            let mut next = current.clone();
            let mut given = 0usize;
            for (k, v) in [
                ("events_hot_days", a.events_hot_days),
                ("events_total_days", a.events_total_days),
                ("captures_days", a.captures_days),
                ("credentials_days", a.credentials_days),
                ("internal_events_days", a.internal_events_days),
                ("case_legal_days", a.case_legal_days),
                ("aggregates_days", a.aggregates_days),
                ("audit_min_days", a.audit_min_days),
                ("source_rollup_days", a.source_rollup_days),
                ("staging_days", a.staging_days),
                ("downsample_lag_hours", a.downsample_lag_hours),
            ] {
                if let Some(v) = v {
                    next.insert(k.to_owned(), Value::from(v));
                    given += 1;
                }
            }
            if given == 0 {
                return Err(CliError::usage(
                    "nothing to change: give a period or --spec",
                ));
            }
            next
        }
    };
    let changed: Vec<String> = next
        .iter()
        .filter(|(k, v)| current.get(*k) != Some(*v))
        .map(|(k, v)| {
            format!(
                "{k} {} -> {}",
                table::cell(current.get(k)),
                table::cell(Some(v))
            )
        })
        .collect();
    if changed.is_empty() && a.spec.is_none() {
        ctx.out.note("no change: the settings already are these");
        return Ok(Exit::Success);
    }
    let put = ctx.op("replaceRetention")?;
    let body = Value::Object(next.clone());
    Call::new(put)
        .if_match(Some("*"))
        .json(&body)
        .check(ctx.contract)?;
    let periods: Vec<(String, u64)> = PREVIEWABLE
        .iter()
        .filter(|k| next.get(**k) != current.get(**k))
        .filter_map(|k| Some(((*k).to_owned(), next.get(*k)?.as_u64()?)))
        .collect();
    let expected = preview(ctx, &periods).await?;
    ctx.confirm(&format!(
        "change retention ({}); an expiry pass would then delete {}",
        if changed.is_empty() {
            "no period differs".to_owned()
        } else {
            changed.join(", ")
        },
        would_delete(&expected)
    ))?;
    let tag = match &a.if_match {
        Some(t) => normalize_etag(t),
        None => match resp.etag() {
            Some(t) => t,
            None => match view.get("etag").and_then(Value::as_str) {
                Some(t) => t.to_owned(),
                None => fetch_etag(ctx, "getRetention", &[]).await?,
            },
        },
    };
    let r = send(ctx, &Call::new(put).if_match(Some(&tag)).json(&body)).await?;
    print_object(ctx, &r, Some(&retention_table))?;
    Ok(Exit::Success)
}
