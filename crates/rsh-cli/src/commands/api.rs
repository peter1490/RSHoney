//! `rsh api <operationId>`: any operation of the contract, with its parameters checked against
//! the contract first. Nothing is console-only.

use std::path::Path;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Call, fetch_list, normalize_etag, print_list, print_object, send};
use crate::Ctx;
use crate::cli::ApiArgs;
use crate::contract::{Operation, ParamIn};
use crate::exit::{CliError, Exit};
use crate::files::OutFile;
use crate::output::sanitize::{sanitize, sanitize_clip};
use crate::output::table::Table;

/// Longest line of an event stream.
const MAX_EVENT_LINE: usize = 1024 * 1024;

fn split_kv(s: &str, what: &str) -> Result<(String, String), CliError> {
    match s.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.to_owned(), v.to_owned())),
        _ => Err(CliError::usage(format!(
            "--{what} expects NAME=VALUE, got `{}`",
            sanitize_clip(s, 80)
        ))),
    }
}

/// Runs `rsh api`.
pub async fn run(ctx: &mut Ctx<'_>, a: ApiArgs) -> Result<Exit, CliError> {
    if a.list {
        return list(ctx, a.module.as_deref());
    }
    let id = a
        .operation
        .clone()
        .ok_or_else(|| CliError::usage("name an operation (see `rsh api --list`)"))?;
    let op = ctx.op(&id)?;
    if a.describe {
        return describe(ctx, op);
    }
    let mut call = Call::new(op);
    for p in &a.path {
        let (k, v) = split_kv(p, "path")?;
        call.path.push((k, v));
    }
    for q in &a.query {
        let (k, v) = split_kv(q, "query")?;
        call.query.push((k, v));
    }
    for h in &a.header {
        let (k, v) = split_kv(h, "header")?;
        if k.eq_ignore_ascii_case("if-match") {
            return Err(CliError::usage("use --if-match for If-Match"));
        }
        if k.eq_ignore_ascii_case("authorization") {
            return Err(CliError::usage(
                "the credential is never accepted on the command line",
            ));
        }
        call.headers.push((k, v));
    }
    call.if_match = a.if_match.as_deref().map(normalize_etag);
    call.check_body = !a.no_body_check;
    if let Some(spec) = &a.body {
        call.body = Some(ctx.read_input(spec)?);
    }
    // Everything is checked before any confirmation or byte on the wire.
    call.check(ctx.contract)?;
    call.user_filter = call.query.iter().any(|(k, _)| k == "q");
    let export = call
        .query
        .iter()
        .any(|(k, v)| k == "format" && (v == "csv" || v == "jsonl"));
    let binary =
        !op.returns_json() && !op.stream && !op.success.iter().all(|s| s.content.is_empty());
    if op.secret && !a.reveal && a.out.is_none() {
        return Err(CliError::usage(format!(
            "{} returns a secret that is shown once: pass --reveal to print it to stdout, or \
             --out PATH to write it to a file readable by you only",
            op.id
        )));
    }
    if (export || binary) && a.out.is_none() {
        return Err(CliError::usage(format!(
            "{} returns a file: name where to write it with --out PATH",
            op.id
        )));
    }
    if !op.is_read() {
        ctx.confirm(&format!("call {} ({} {})", op.id, op.method, op.path))?;
    }
    if op.stream {
        return stream_events(ctx, &call).await;
    }
    if let Some(path) = &a.out {
        download(ctx, &call, path, a.force).await?;
        return Ok(Exit::Success);
    }
    if a.all {
        if !op.pages() {
            return Err(CliError::usage(format!("{} is not a paged list", op.id)));
        }
        let r = fetch_list(ctx, call, true, a.max_items).await?;
        print_list(ctx, &r, None, true)?;
        return Ok(Exit::Success);
    }
    let resp = send(ctx, &call).await?;
    if op.secret {
        // --reveal: the exact answer, once, on stdout; never in a table or a log.
        ctx.out.line(
            &crate::output::json::reencode(&resp.body, true)
                .map_err(|e| CliError::Network(e.to_string()))?,
        )?;
        return Ok(Exit::Success);
    }
    let page = op.list
        && serde_json::from_slice::<Value>(&resp.body)
            .is_ok_and(|v| v.get("items").is_some_and(Value::is_array));
    if page && !ctx.out.is_json() {
        let v = resp.json()?;
        let items = v
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        ctx.out.table(&crate::output::table::generic(&items))?;
        if v.get("next_cursor").and_then(Value::as_str).is_some() {
            ctx.out.note("more rows: pass --all");
        }
        return Ok(Exit::Success);
    }
    if page && ctx.out.format == crate::output::OutputFormat::Jsonl {
        let r = super::ListResult {
            items: serde_json::from_slice::<PageItems>(&resp.body)
                .map(|p| p.items)
                .unwrap_or_default(),
            next_cursor: None,
            total: None,
            first_body: Vec::new(),
            pages: 1,
            truncated: false,
        };
        print_list(ctx, &r, None, false)?;
        return Ok(Exit::Success);
    }
    print_object(ctx, &resp, None)?;
    Ok(Exit::Success)
}

#[derive(serde::Deserialize)]
struct PageItems {
    items: Vec<Box<serde_json::value::RawValue>>,
}

fn list(ctx: &mut Ctx<'_>, module: Option<&str>) -> Result<Exit, CliError> {
    let ops: Vec<&Operation> = ctx
        .contract
        .ops
        .values()
        .filter(|o| module.is_none_or(|m| o.module == m))
        .collect();
    if ops.is_empty() {
        return Err(CliError::usage(format!(
            "no operation in module `{}`",
            sanitize(module.unwrap_or(""))
        )));
    }
    if ctx.out.is_json() {
        let rows: Vec<Value> = ops
            .iter()
            .map(|o| {
                json!({
                    "operation_id": o.id, "method": o.method, "path": o.path, "module": o.module,
                    "summary": o.summary, "access": {"kind": o.access.kind, "permissions": o.access.permissions},
                    "audit": o.audit, "list": o.list, "stream": o.stream, "secret": o.secret,
                    "if_match": o.requires_if_match(),
                })
            })
            .collect();
        if ctx.out.format == crate::output::OutputFormat::Jsonl {
            for r in &rows {
                ctx.out.json_value(r)?;
            }
            return Ok(Exit::Success);
        }
        ctx.out.json_value(&rows)?;
        return Ok(Exit::Success);
    }
    let mut t = Table::new(["operation", "method", "path", "module", "access"]);
    for o in ops {
        t.row(vec![
            o.id.clone(),
            o.method.clone(),
            o.path.clone(),
            o.module.clone(),
            o.access_line(),
        ]);
    }
    ctx.out.table(&t)?;
    Ok(Exit::Success)
}

fn schema_name(s: &Value) -> String {
    s.get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.rsplit('/').next())
        .map(str::to_owned)
        .unwrap_or_else(|| serde_json::to_string(s).unwrap_or_default())
}

fn describe(ctx: &mut Ctx<'_>, op: &Operation) -> Result<Exit, CliError> {
    if ctx.out.is_json() {
        let params: Vec<Value> = op
            .params
            .iter()
            .map(|p| {
                json!({"name": p.name, "in": format!("{:?}", p.location).to_lowercase(),
                       "required": p.required, "schema": p.schema, "description": p.description})
            })
            .collect();
        let v = json!({
            "operation_id": op.id, "method": op.method, "path": op.path, "module": op.module,
            "summary": op.summary, "description": op.description, "parameters": params,
            "body": op.body, "body_required": op.body_required,
            "success": op.success.iter().map(|s| json!({"status": s.status, "content": s.content.iter().map(|(t, sc)| json!({"type": t, "schema": sc})).collect::<Vec<_>>(), "etag": s.etag})).collect::<Vec<_>>(),
            "error_codes": op.error_codes, "access": {"kind": op.access.kind, "permissions": op.access.permissions},
            "audit": op.audit, "list": op.list, "stream": op.stream, "secret": op.secret,
        });
        ctx.out.json_value(&v)?;
        return Ok(Exit::Success);
    }
    let mut t = Table::new(["field", "value"]);
    t.row(vec!["operation".into(), op.id.clone()]);
    t.row(vec!["request".into(), format!("{} {}", op.method, op.path)]);
    t.row(vec!["summary".into(), op.summary.clone()]);
    t.row(vec!["module".into(), op.module.clone()]);
    t.row(vec!["access".into(), op.access_line()]);
    t.row(vec!["audit".into(), op.audit.clone()]);
    for (loc, name) in [
        (ParamIn::Path, "path"),
        (ParamIn::Query, "query"),
        (ParamIn::Header, "header"),
    ] {
        for p in op.params_in(loc) {
            t.row(vec![
                format!("{name} {}", p.name),
                format!(
                    "{}{}",
                    if p.required { "required; " } else { "" },
                    schema_name(&p.schema)
                ),
            ]);
        }
    }
    if let Some(b) = &op.body {
        t.row(vec![
            "body".into(),
            format!(
                "{}{}",
                if op.body_required { "required; " } else { "" },
                schema_name(b)
            ),
        ]);
    }
    for s in &op.success {
        let types: Vec<String> = s
            .content
            .iter()
            .map(|(t, sc)| match sc {
                Some(sc) => format!("{t} {}", schema_name(sc)),
                None => t.clone(),
            })
            .collect();
        t.row(vec![
            format!("{}", s.status),
            format!("{}{}", types.join("; "), if s.etag { "; ETag" } else { "" }),
        ]);
    }
    t.row(vec!["problem codes".into(), op.error_codes.join(", ")]);
    let mut flags = Vec::new();
    if op.list {
        flags.push("list (q, sort, cursor, limit, from, to, format)");
    }
    if op.stream {
        flags.push("event stream");
    }
    if op.secret {
        flags.push("returns a secret (--reveal or --out)");
    }
    if !flags.is_empty() {
        t.row(vec!["notes".into(), flags.join("; ")]);
    }
    let saved = ctx.out.wide;
    ctx.out.wide = true;
    let r = ctx.out.table(&t);
    ctx.out.wide = saved;
    r?;
    Ok(Exit::Success)
}

/// Streams a successful response body to `path` (mode 0600, no overwrite without `force`),
/// capped, and checks the digest the API declares (`Digest: sha-256=…`, and the `sha256` path
/// parameter of object downloads).
pub async fn download(
    ctx: &mut Ctx<'_>,
    call: &Call,
    path: &Path,
    force: bool,
) -> Result<(), CliError> {
    call.check(ctx.contract)?;
    super::check_filter_fields(ctx, call).await?;
    // The file is created before the request: a path that cannot be written costs no download.
    let mut file = OutFile::create(path, force)?;
    let client = ctx.client()?;
    let mut resp = client.open(&call.request()).await?;
    let cap = client.config().max_download_bytes;
    let declared = resp
        .headers()
        .get("digest")
        .and_then(|v| v.to_str().ok())
        .and_then(|d| {
            d.split(',')
                .map(str::trim)
                .find_map(|p| {
                    p.strip_prefix("sha-256=")
                        .or_else(|| p.strip_prefix("SHA-256="))
                })
                .map(str::to_owned)
        });
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    loop {
        let chunk = resp.chunk().await.map_err(|e| {
            CliError::Network(format!(
                "download interrupted: {}",
                sanitize_clip(&e.without_url().to_string(), 200)
            ))
        })?;
        let Some(chunk) = chunk else { break };
        total = total.saturating_add(chunk.len() as u64);
        if total > cap {
            return Err(CliError::Network(format!(
                "the download is larger than the {cap}-byte limit"
            )));
        }
        hasher.update(&chunk);
        file.write_all(&chunk)?;
    }
    let digest = hasher.finalize();
    if let Some(d) = declared {
        use base64::Engine;
        let ok = base64::engine::general_purpose::STANDARD
            .decode(d.trim())
            .is_ok_and(|b| b.as_slice() == digest.as_slice());
        if !ok {
            return Err(CliError::Network(
                "the download does not match its Digest header; discarded".to_owned(),
            ));
        }
    }
    let hex = hex::encode(digest);
    if call.op.path.contains("{sha256}")
        && let Some((_, want)) = call.path.iter().find(|(k, _)| k == "sha256")
        && !want.eq_ignore_ascii_case(&hex)
    {
        return Err(CliError::Network(
            "the download does not match the requested digest; discarded".to_owned(),
        ));
    }
    let written = file.commit()?;
    ctx.out.note(&format!(
        "wrote {total} bytes to {} (sha256 {hex})",
        written.display()
    ));
    Ok(())
}

/// Follows a `text/event-stream` response: one line per event (JSON lines in the JSON formats,
/// `event data` escaped in table format) until the stream ends.
async fn stream_events(ctx: &mut Ctx<'_>, call: &Call) -> Result<Exit, CliError> {
    let client = ctx.client()?;
    let mut resp = client.open(&call.request()).await?;
    let mut line: Vec<u8> = Vec::new();
    let mut event = String::new();
    let mut data = String::new();
    loop {
        let chunk = resp.chunk().await.map_err(|e| {
            CliError::Network(format!(
                "stream interrupted: {}",
                sanitize_clip(&e.without_url().to_string(), 200)
            ))
        })?;
        let Some(chunk) = chunk else { break };
        for &b in chunk.iter() {
            if b != b'\n' {
                if line.len() >= MAX_EVENT_LINE {
                    return Err(CliError::Network(
                        "an event-stream line exceeds 1 MiB".to_owned(),
                    ));
                }
                line.push(b);
                continue;
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let text = String::from_utf8_lossy(&line).into_owned();
            line.clear();
            if text.is_empty() {
                if !data.is_empty() {
                    emit_event(ctx, &event, &data)?;
                }
                event.clear();
                data.clear();
            } else if let Some(v) = text.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(v.strip_prefix(' ').unwrap_or(v));
                if data.len() > MAX_EVENT_LINE {
                    return Err(CliError::Network("an event exceeds 1 MiB".to_owned()));
                }
            } else if let Some(v) = text.strip_prefix("event:") {
                event = v.trim().chars().take(64).collect();
            }
        }
    }
    Ok(Exit::Success)
}

fn emit_event(ctx: &mut Ctx<'_>, event: &str, data: &str) -> Result<(), CliError> {
    let name = if event.is_empty() { "message" } else { event };
    if ctx.out.is_json() {
        let data_json = if serde_json::from_str::<serde::de::IgnoredAny>(data).is_ok() {
            data.to_owned()
        } else {
            serde_json::to_string(data).unwrap_or_else(|_| "null".to_owned())
        };
        let doc = format!(
            "{{\"event\":{},\"data\":{data_json}}}",
            serde_json::to_string(name).unwrap_or_default()
        );
        let s = crate::output::json::reencode(doc.as_bytes(), false)
            .map_err(|e| CliError::Network(e.to_string()))?;
        ctx.out.line(&s)?;
    } else {
        let max = if ctx.out.wide { 100_000 } else { 200 };
        ctx.out
            .line(&format!("{} {}", sanitize(name), sanitize_clip(data, max)))?;
    }
    ctx.out.flush();
    Ok(())
}
