//! Commands: the generic `rsh api` and the curated workflow commands, over shared helpers that
//! check every call against the contract before sending it.

pub mod api;
pub mod content;
pub mod curated;
pub mod evidence;
pub mod manage;
pub mod platform;
pub mod workflows;

use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;

use crate::Ctx;
use crate::cli::{Command, ListArgs};
use crate::client::{Request, Response};
use crate::contract::schema::coerce;
use crate::contract::{Contract, Operation, ParamIn};
use crate::exit::{CliError, Exit};
use crate::output::OutputFormat;
use crate::output::sanitize::sanitize;
use crate::output::table::{self, Table};

/// Most pages followed by `--all`.
const MAX_PAGES: usize = 10_000;
/// Longest cursor accepted from the API.
const MAX_CURSOR: usize = 4096;

/// Runs a parsed command.
pub async fn dispatch(ctx: &mut Ctx<'_>, cmd: Command) -> Result<Exit, CliError> {
    match cmd {
        Command::Api(a) => api::run(ctx, a).await,
        Command::Whoami => curated::whoami(ctx).await,
        Command::Sessions(c) => curated::sessions(ctx, c).await,
        Command::Alerts(c) => curated::alerts(ctx, c).await,
        Command::Decoys(c) => curated::decoys(ctx, c).await,
        Command::Fleet(c) => crate::fleet::run(ctx, c).await,
        Command::KillSwitch(c) => curated::kill_switch(ctx, c).await,
        Command::Approvals(c) => curated::approvals(ctx, c).await,
        Command::Feeds(c) => curated::feeds(ctx, c).await,
        Command::Exploits(c) => curated::exploits(ctx, c).await,
        Command::Cases(c) => workflows::cases(ctx, c).await,
        Command::Credentials(c) => workflows::credentials(ctx, c).await,
        Command::Honeytokens(c) => workflows::honeytokens(ctx, c).await,
        Command::Profiles(c) => workflows::profiles(ctx, c).await,
        Command::Campaigns(c) => workflows::campaigns(ctx, c).await,
        Command::Misses(c) => workflows::misses(ctx, c).await,
        Command::Artifacts(c) => workflows::artifacts(ctx, c).await,
        Command::Novelty(c) => workflows::novelty(ctx, c).await,
        Command::Disclosures(c) => workflows::disclosures(ctx, c).await,
        Command::Hunt(a) => evidence::hunt(ctx, a).await,
        Command::Actors(c) => evidence::actors(ctx, c).await,
        Command::Routes(c) => manage::routes(ctx, c).await,
        Command::Maintenance(c) => manage::maintenance(ctx, c).await,
        Command::Reports(c) => manage::reports(ctx, c).await,
        Command::RuleDrafts(c) => content::rule_drafts(ctx, c).await,
        Command::Searches(c) => content::searches(ctx, c).await,
        Command::Admin(c) => manage::admin(ctx, c).await,
    }
}

/// An `If-Match` value as the API expects it: `*`, or quoted strong tags (`abc` becomes
/// `"abc"`).
pub fn normalize_etag(s: &str) -> String {
    let t = s.trim();
    if t == "*" || t.starts_with('"') || t.starts_with("W/") {
        t.to_owned()
    } else {
        format!("\"{t}\"")
    }
}

/// A call to one operation, checked against the contract before it is sent.
#[derive(Clone, Debug)]
pub struct Call {
    /// The operation.
    pub op: &'static Operation,
    /// Path parameters.
    pub path: Vec<(String, String)>,
    /// Query parameters.
    pub query: Vec<(String, String)>,
    /// Declared header parameters other than `If-Match`.
    pub headers: Vec<(String, String)>,
    /// `If-Match`.
    pub if_match: Option<String>,
    /// JSON body.
    pub body: Option<Vec<u8>>,
    /// Check the body against the contract.
    pub check_body: bool,
    /// The filter `q` was written by the person: its field names are checked against the
    /// list's published catalog before the request.
    pub user_filter: bool,
}

impl Call {
    /// A call of `op`.
    pub fn new(op: &'static Operation) -> Self {
        Self {
            op,
            path: Vec::new(),
            query: Vec::new(),
            headers: Vec::new(),
            if_match: None,
            body: None,
            check_body: true,
            user_filter: false,
        }
    }

    /// Sets the query of a list command (filter, range, sort and page size).
    pub fn list_args(mut self, l: &ListArgs) -> Self {
        self.query = list_query(l);
        self.user_filter = l.filter.is_some();
        self
    }

    /// Adds a path parameter.
    pub fn path(mut self, k: &str, v: &str) -> Self {
        self.path.push((k.to_owned(), v.to_owned()));
        self
    }

    /// Adds a query parameter.
    pub fn query(mut self, k: &str, v: &str) -> Self {
        self.query.push((k.to_owned(), v.to_owned()));
        self
    }

    /// Adds a query parameter when present.
    pub fn query_opt(self, k: &str, v: Option<&str>) -> Self {
        match v {
            Some(v) => self.query(k, v),
            None => self,
        }
    }

    /// Sets `If-Match` (normalised).
    pub fn if_match(mut self, etag: Option<&str>) -> Self {
        self.if_match = etag.map(normalize_etag);
        self
    }

    /// Sets a JSON body.
    pub fn json(mut self, v: &Value) -> Self {
        self.body = serde_json::to_vec(v).ok();
        self
    }

    /// Checks parameters (and the body unless disabled) against the contract.
    pub fn check(&self, contract: &Contract) -> Result<(), CliError> {
        let op = self.op;
        let v = contract.validator();
        let mut problems: Vec<String> = Vec::new();
        for (loc, given, what) in [
            (ParamIn::Path, &self.path, "path"),
            (ParamIn::Query, &self.query, "query"),
            (ParamIn::Header, &self.headers, "header"),
        ] {
            let mut seen: Vec<&str> = Vec::new();
            for (k, val) in given {
                let Some(p) = op.param(loc, k) else {
                    let allowed: Vec<&str> = op.params_in(loc).map(|p| p.name.as_str()).collect();
                    problems.push(format!(
                        "{} has no {what} parameter `{}` (allowed: {})",
                        op.id,
                        sanitize(k),
                        if allowed.is_empty() {
                            "none".to_owned()
                        } else {
                            allowed.join(", ")
                        }
                    ));
                    continue;
                };
                if seen.contains(&p.name.as_str()) {
                    problems.push(format!("{what} parameter `{}` given twice", p.name));
                }
                seen.push(p.name.as_str());
                if loc == ParamIn::Query && p.name == "q" {
                    // The filter language is checked here, so a malformed filter costs no
                    // request.
                    if let Err(e) = crate::filter::check(val) {
                        problems.push(format!("query parameter `q`: {e}"));
                    }
                }
                let value = coerce(&v, &p.schema, val);
                for e in v.validate(&p.schema, &value) {
                    problems.push(format!("{what} parameter `{}`: {}", p.name, sanitize(&e)));
                }
            }
            for p in op.params_in(loc) {
                if p.required
                    && !seen.iter().any(|s| s.eq_ignore_ascii_case(&p.name))
                    && !(loc == ParamIn::Header && p.name.eq_ignore_ascii_case("if-match"))
                {
                    problems.push(format!("missing required {what} parameter `{}`", p.name));
                }
            }
        }
        if op.requires_if_match() && self.if_match.is_none() {
            problems.push(format!("{} requires If-Match (--if-match)", op.id));
        }
        match (&op.body, &self.body) {
            (None, Some(_)) => problems.push(format!("{} takes no body", op.id)),
            (Some(_), None) if op.body_required => {
                problems.push(format!("{} requires a JSON body (--body @FILE)", op.id));
            }
            (Some(schema), Some(bytes)) if self.check_body => {
                match serde_json::from_slice::<Value>(bytes) {
                    Ok(body) => {
                        for e in v.validate(schema, &body) {
                            problems.push(format!("body: {}", sanitize(&e)));
                        }
                    }
                    Err(e) => problems.push(format!(
                        "the body is not JSON: {}",
                        sanitize(&e.to_string())
                    )),
                }
            }
            _ => {}
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(CliError::Usage(format!(
                "the request does not match the contract:\n  {}",
                problems.join("\n  ")
            )))
        }
    }

    /// The client request.
    pub fn request(&self) -> Request<'static> {
        Request {
            op: self.op,
            path: self.path.clone(),
            query: self.query.clone(),
            if_match: self.if_match.clone(),
            headers: self.headers.clone(),
            body: self.body.clone(),
        }
    }
}

/// Checks the field names of a person's filter against the catalog the list publishes
/// (`getListFields`). The catalog is an aid: when it cannot be read (offline, an older API, a
/// key that may not read it) the filter goes to the API as written, which judges it.
pub async fn check_filter_fields(ctx: &mut Ctx<'_>, call: &Call) -> Result<(), CliError> {
    if !call.user_filter || !call.op.list {
        return Ok(());
    }
    let Some((_, q)) = call.query.iter().find(|(k, _)| k == "q") else {
        return Ok(());
    };
    // A malformed filter is reported by `Call::check`.
    let Ok(summary) = crate::filter::check(q) else {
        return Ok(());
    };
    if summary.field_terms.is_empty() {
        return Ok(());
    }
    let (Ok(op), Ok(client)) = (ctx.op("getListFields"), ctx.client()) else {
        return Ok(());
    };
    let catalog = Call::new(op).path("operation_id", &call.op.id);
    if catalog.check(ctx.contract).is_err() {
        return Ok(());
    }
    let Ok(resp) = client.send(&catalog.request()).await else {
        return Ok(());
    };
    #[derive(Deserialize)]
    struct Catalog {
        #[serde(default)]
        fields: Vec<crate::filter::CatalogField>,
    }
    let Ok(c) = serde_json::from_slice::<Catalog>(&resp.body) else {
        return Ok(());
    };
    if c.fields.is_empty() {
        return Ok(());
    }
    let problems = crate::filter::check_fields(&summary, &c.fields);
    if problems.is_empty() {
        return Ok(());
    }
    Err(CliError::Usage(format!(
        "the filter does not fit {}:\n  {}",
        call.op.id,
        problems.join("\n  ")
    )))
}

/// Checks and sends a call; reads the whole body.
pub async fn send(ctx: &mut Ctx<'_>, call: &Call) -> Result<Response, CliError> {
    call.check(ctx.contract)?;
    check_filter_fields(ctx, call).await?;
    let client = ctx.client()?;
    Ok(client.send(&call.request()).await?)
}

/// Reads an object and returns its entity tag (header, or `meta.etag` / `etag` in the body).
pub async fn fetch_etag(
    ctx: &mut Ctx<'_>,
    op_id: &str,
    path: &[(&str, &str)],
) -> Result<String, CliError> {
    let op = ctx.op(op_id)?;
    let mut call = Call::new(op);
    for (k, v) in path {
        call = call.path(k, v);
    }
    let resp = send(ctx, &call).await?;
    if let Some(t) = resp.etag() {
        return Ok(t);
    }
    let v = resp.json()?;
    v.pointer("/meta/etag")
        .or_else(|| v.get("etag"))
        .and_then(Value::as_str)
        .filter(|t| t.len() <= 256 && t.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_owned)
        .ok_or_else(|| CliError::Network(format!("{op_id} returned no entity tag")))
}

/// Query parameters of a list command.
pub fn list_query(l: &ListArgs) -> Vec<(String, String)> {
    let mut q = Vec::new();
    for (k, v) in [
        ("q", l.filter.as_deref()),
        ("from", l.from.as_deref()),
        ("to", l.to.as_deref()),
        ("sort", l.sort.as_deref()),
    ] {
        if let Some(v) = v {
            q.push((k.to_owned(), v.to_owned()));
        }
    }
    if let Some(n) = l.limit {
        q.push(("limit".to_owned(), n.to_string()));
    }
    q
}

#[derive(Deserialize)]
struct RawPage {
    items: Vec<Box<RawValue>>,
    #[serde(default)]
    next_cursor: Option<String>,
    #[serde(default)]
    total: Option<u64>,
}

/// Rows of a list, as raw JSON (exact).
pub struct ListResult {
    /// Rows.
    pub items: Vec<Box<RawValue>>,
    /// Cursor of the next page (absent on the last page or with `--all`).
    pub next_cursor: Option<String>,
    /// Total matching rows, when the API knows.
    pub total: Option<u64>,
    /// The first page as received.
    pub first_body: Vec<u8>,
    /// Pages read.
    pub pages: usize,
    /// Stopped at `max_items`.
    pub truncated: bool,
}

/// Reads a list: one page, or every page with `all` (at most `max_items` rows).
pub async fn fetch_list(
    ctx: &mut Ctx<'_>,
    base: Call,
    all: bool,
    max_items: usize,
) -> Result<ListResult, CliError> {
    let mut out = ListResult {
        items: Vec::new(),
        next_cursor: None,
        total: None,
        first_body: Vec::new(),
        pages: 0,
        truncated: false,
    };
    let mut base = base;
    if base.user_filter {
        // Once for the whole list, not for every page.
        base.check(ctx.contract)?;
        check_filter_fields(ctx, &base).await?;
        base.user_filter = false;
    }
    let mut cursor: Option<String> = None;
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    loop {
        let mut call = base.clone();
        if let Some(c) = &cursor {
            call.query.retain(|(k, _)| k != "cursor");
            call = call.query("cursor", c);
        }
        let resp = send(ctx, &call).await?;
        let page: RawPage = serde_json::from_slice(&resp.body).map_err(|e| {
            CliError::Network(format!(
                "malformed list page from {}: {}",
                base.op.id,
                sanitize(&e.to_string())
            ))
        })?;
        if out.pages == 0 {
            out.first_body = resp.body.clone();
            out.total = page.total;
        }
        out.pages += 1;
        for it in page.items {
            if out.items.len() >= max_items {
                out.truncated = true;
                break;
            }
            out.items.push(it);
        }
        let next = page.next_cursor.filter(|c| !c.is_empty());
        if let Some(c) = &next
            && c.len() > MAX_CURSOR
        {
            return Err(CliError::Network(
                "the API returned an oversized cursor".to_owned(),
            ));
        }
        if !all || out.truncated || next.is_none() {
            out.next_cursor = next;
            return Ok(out);
        }
        if out.pages >= MAX_PAGES {
            return Err(CliError::Network(format!(
                "more than {MAX_PAGES} pages; narrow the filter"
            )));
        }
        let c = next.unwrap_or_default();
        if !seen.insert(c.clone()) {
            return Err(CliError::Network(
                "the API returned the same cursor twice".to_owned(),
            ));
        }
        cursor = Some(c);
    }
}

/// Prints a list: a table (given columns, or generic), the page as received (`json`, one
/// page), every row (`json` with `--all`), or one row per line (`jsonl`).
pub fn print_list(
    ctx: &mut Ctx<'_>,
    r: &ListResult,
    cols: Option<&[(&str, &str)]>,
    all: bool,
) -> Result<(), CliError> {
    match ctx.out.format {
        OutputFormat::Json => {
            if !all {
                return ctx.out.json_body(&r.first_body);
            }
            let mut doc = String::from("{\"items\":[");
            for (i, it) in r.items.iter().enumerate() {
                if i > 0 {
                    doc.push(',');
                }
                doc.push_str(it.get());
            }
            doc.push_str("]}");
            ctx.out.json_body(doc.as_bytes())
        }
        OutputFormat::Jsonl => {
            for it in &r.items {
                let s = crate::output::json::reencode(it.get().as_bytes(), false)
                    .map_err(|e| CliError::Network(e.to_string()))?;
                ctx.out.line(&s)?;
            }
            Ok(())
        }
        OutputFormat::Table => {
            let values: Vec<Value> = r
                .items
                .iter()
                .map(|it| serde_json::from_str(it.get()).unwrap_or(Value::Null))
                .collect();
            let t = match cols {
                Some(c) => table::columns(&values, c),
                None => table::generic(&values),
            };
            ctx.out.table(&t)?;
            let shown = r.items.len();
            match (r.total, &r.next_cursor) {
                (Some(t), _) if t as usize != shown => {
                    ctx.out.note(&format!("{shown} of {t} rows"))
                }
                _ => {}
            }
            if r.truncated {
                ctx.out
                    .note(&format!("stopped after {shown} rows (--max-items)"));
            } else if r.next_cursor.is_some() {
                ctx.out.note("more rows: pass --all");
            }
            Ok(())
        }
    }
}

/// Prints one response body: JSON as received, or a table (`render`, else key/value).
pub fn print_object(
    ctx: &mut Ctx<'_>,
    resp: &Response,
    render: Option<&dyn Fn(&Value) -> Table>,
) -> Result<(), CliError> {
    if resp.body.is_empty() {
        if !ctx.out.is_json() {
            ctx.out.note(&format!("done (HTTP {})", resp.status));
        }
        return Ok(());
    }
    if ctx.out.is_json() {
        ctx.out.json_body(&resp.body)?;
    } else {
        let v = resp.json()?;
        let t = match render {
            Some(f) => f(&v),
            None => table::key_values(&v),
        };
        ctx.out.table(&t)?;
        if let Some(tag) = resp.etag() {
            ctx.out.note(&format!("etag: {tag}"));
        }
    }
    if resp.status == 202 {
        ctx.out
            .note("accepted: the work is queued; check its status later");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etags() {
        assert_eq!(normalize_etag("abc"), "\"abc\"");
        assert_eq!(normalize_etag("\"abc\""), "\"abc\"");
        assert_eq!(normalize_etag(" * "), "*");
    }

    #[test]
    fn checks_calls() {
        let Ok(c) = crate::contract::contract() else {
            return;
        };
        let Some(op) = c.op("setDecoyLifecycle") else {
            return;
        };
        let call = Call::new(op).path("id", "dcy_0aaaaaaaaaaaaaaaaaaaaaaaaa");
        let e = call
            .clone()
            .json(&serde_json::json!({"state": "active"}))
            .check(c);
        assert!(e.is_err(), "If-Match is required");
        let ok = call
            .clone()
            .if_match(Some("x"))
            .json(&serde_json::json!({"state": "active"}))
            .check(c);
        assert!(ok.is_ok(), "{ok:?}");
        let bad = Call::new(op)
            .path("id", "../../admin")
            .if_match(Some("x"))
            .json(&serde_json::json!({"state": "everywhere"}))
            .check(c);
        let msg = bad.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(msg.contains("path parameter `id`"), "{msg}");
        assert!(msg.contains("body"), "{msg}");
        let Some(list) = c.op("listDecoys") else {
            return;
        };
        let unknown = Call::new(list).query("bogus", "1").check(c);
        assert!(unknown.is_err());
        let limit = Call::new(list).query("limit", "1000").check(c);
        assert!(limit.is_err());
    }
}
