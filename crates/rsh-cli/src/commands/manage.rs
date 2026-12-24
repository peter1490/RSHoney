//! Detection routing (notification routes with their rate limits and digests), maintenance
//! windows (with their severity ceiling and calendar recurrence), reports (the four output
//! formats, and the rendered output fetched by its SHA-256 through `downloadObject`) and two
//! administration operations (quarantined pipeline events, roll-up rebuilds).
//!
//! Every change is checked against the contract before anything is sent and asks for
//! confirmation (or `--yes`): routes and windows decide which alerts reach the SOC, schedules
//! send reports to people, and rebuilds rewrite the store's views.

use serde_json::{Value, json};

use super::api::download;
use super::evidence::is_sha256;
use super::workflows::object;
use super::{
    Call, ListResult, fetch_etag, fetch_list, normalize_etag, print_list, print_object, send,
};
use crate::Ctx;
use crate::cli::{
    AdminCmd, DeleteArgs, DigestArgs, ListArgs, MaintenanceArgs, MaintenanceCmd, RateLimitArgs,
    ReplaceArgs, ReportsCmd, RoutesCmd,
};
use crate::client::Response;
use crate::exit::{CliError, Exit};
use crate::output::OutputFormat;
use crate::output::table::{self, Table};

/// Columns of `rsh reports ls`.
const REPORT_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("kind", "/kind"),
    ("title", "/title"),
    ("format", "/format"),
    ("state", "/status/state"),
    ("requested", "/requested_at"),
    ("by", "/requested_by"),
    ("from", "/period/from"),
    ("to", "/period/to"),
    ("media type", "/status/output/media_type"),
    ("size", "/status/output/size"),
    ("output sha256", "/status/output/sha256"),
];
/// Columns of `rsh reports schedules`.
const SCHEDULE_COLS: &[(&str, &str)] = &[
    ("id", "/id"),
    ("name", "/name"),
    ("kind", "/kind"),
    ("cadence", "/cadence"),
    ("hour utc", "/hour_utc"),
    ("weekday", "/weekday"),
    ("day", "/day_of_month"),
    ("format", "/format"),
    ("enabled", "/enabled"),
    ("recipients", "/recipients"),
    ("next run", "/next_run_at"),
];

fn is_null(v: Option<&Value>) -> bool {
    v.is_none_or(Value::is_null)
}

/// `max/per`, overflow and exemption of a route's rate limit, or `-`.
fn rate_summary(spec: &Value) -> String {
    let r = spec.get("rate_limit");
    if is_null(r) {
        return "-".to_owned();
    }
    let r = r.unwrap_or(&Value::Null);
    let mut s = format!("{}/{}", table::at(r, "/max"), table::at(r, "/per"));
    if !is_null(r.get("overflow")) {
        s.push_str(&format!(", overflow {}", table::at(r, "/overflow")));
    }
    if !is_null(r.get("exempt_min_severity")) {
        s.push_str(&format!(
            ", exempt from {}",
            table::at(r, "/exempt_min_severity")
        ));
    }
    s
}

/// Period, immediate severity and size of a route's digest, or `-`.
fn digest_summary(spec: &Value) -> String {
    let d = spec.get("digest");
    if is_null(d) {
        return "-".to_owned();
    }
    let d = d.unwrap_or(&Value::Null);
    let mut s = format!("every {}", table::at(d, "/every"));
    if !is_null(d.get("immediate_min_severity")) {
        s.push_str(&format!(
            ", immediate from {}",
            table::at(d, "/immediate_min_severity")
        ));
    }
    if !is_null(d.get("max_items")) {
        s.push_str(&format!(", at most {} items", table::at(d, "/max_items")));
    }
    s
}

/// Recurrence of a maintenance window: `repeat_every … until …`, its calendar, or `-`.
fn recurrence_summary(spec: &Value) -> String {
    if let Some(c) = spec.get("calendar").filter(|c| c.is_object()) {
        let mut s = format!(
            "calendar: at {} for {}",
            table::at(c, "/at"),
            table::at(c, "/duration")
        );
        for (label, k) in [
            ("weekdays", "weekdays"),
            ("nth", "nth"),
            ("days", "days"),
            ("months", "months"),
        ] {
            if c.get(k)
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                s.push_str(&format!("; {label} {}", table::at(c, &format!("/{k}"))));
            }
        }
        if !is_null(c.get("utc_offset")) {
            s.push_str(&format!("; utc {}", table::at(c, "/utc_offset")));
        }
        return s;
    }
    if !is_null(spec.get("repeat_every")) {
        return format!(
            "every {} until {}",
            table::at(spec, "/repeat_every"),
            table::at(spec, "/until")
        );
    }
    "-".to_owned()
}

/// A FIELD / VALUE table of a `…View` (`id`, `spec`, `meta`), with `extra` summary rows.
fn view_table(v: &Value, extra: &[(&str, String)]) -> Table {
    let mut t = Table::new(["field", "value"]);
    t.row(vec!["id".into(), table::at(v, "/id")]);
    if let Some(Value::Object(spec)) = v.get("spec") {
        for (k, x) in spec {
            t.row(vec![k.clone(), table::cell(Some(x))]);
        }
    }
    for (k, x) in extra {
        t.row(vec![(*k).to_owned(), x.clone()]);
    }
    // Whatever else the API says of the record itself (a newer contract adds `enforced`).
    if let Value::Object(m) = v {
        for (k, x) in m {
            if !matches!(k.as_str(), "id" | "spec" | "meta") {
                t.row(vec![k.clone(), table::cell(Some(x))]);
            }
        }
    }
    t.row(vec!["revision".into(), table::at(v, "/meta/revision")]);
    t.row(vec!["etag".into(), table::at(v, "/meta/etag")]);
    t
}

fn route_table(v: &Value) -> Table {
    let spec = v.get("spec").unwrap_or(&Value::Null);
    view_table(
        v,
        &[
            ("rate limit (summary)", rate_summary(spec)),
            ("digest (summary)", digest_summary(spec)),
        ],
    )
}

fn window_table(v: &Value) -> Table {
    let spec = v.get("spec").unwrap_or(&Value::Null);
    view_table(v, &[("recurrence (summary)", recurrence_summary(spec))])
}

/// A computed table column: its header and the function giving a row's cell.
type ComputedColumn<'a> = (&'a str, fn(&Value) -> String);

/// Prints a list: the page as received in the JSON formats, else a table of the given
/// columns plus computed ones.
fn print_rows(
    ctx: &mut Ctx<'_>,
    r: &ListResult,
    all: bool,
    cols: &[(&str, &str)],
    computed: &[ComputedColumn<'_>],
) -> Result<(), CliError> {
    if ctx.out.format != OutputFormat::Table {
        return print_list(ctx, r, None, all);
    }
    let headers: Vec<&str> = cols
        .iter()
        .map(|(h, _)| *h)
        .chain(computed.iter().map(|(h, _)| *h))
        .collect();
    let mut t = Table::new(headers);
    for raw in &r.items {
        let v: Value = serde_json::from_str(raw.get()).unwrap_or(Value::Null);
        let mut row: Vec<String> = cols.iter().map(|(_, p)| table::at(&v, p)).collect();
        row.extend(computed.iter().map(|(_, f)| f(&v)));
        t.row(row);
    }
    ctx.out.table(&t)?;
    let shown = r.items.len();
    if let Some(total) = r.total
        && usize::try_from(total).ok() != Some(shown)
    {
        ctx.out.note(&format!("{shown} of {total} rows"));
    }
    if r.truncated {
        ctx.out
            .note(&format!("stopped after {shown} rows (--max-items)"));
    } else if r.next_cursor.is_some() {
        ctx.out.note("more rows: pass --all");
    }
    Ok(())
}

pub(crate) async fn list_rows(
    ctx: &mut Ctx<'_>,
    op_id: &str,
    l: &ListArgs,
    cols: &[(&str, &str)],
    computed: &[ComputedColumn<'_>],
) -> Result<Exit, CliError> {
    let op = ctx.op(op_id)?;
    let call = Call::new(op).list_args(l);
    let r = fetch_list(ctx, call, l.all, l.max_items).await?;
    print_rows(ctx, &r, l.all, cols, computed)?;
    Ok(Exit::Success)
}

pub(crate) async fn get_view(
    ctx: &mut Ctx<'_>,
    op_id: &str,
    id: &str,
    render: &dyn Fn(&Value) -> Table,
) -> Result<Exit, CliError> {
    let op = ctx.op(op_id)?;
    let resp = send(ctx, &Call::new(op).path("id", id)).await?;
    print_object(ctx, &resp, Some(render))?;
    Ok(Exit::Success)
}

/// Reads a JSON specification (`@FILE` or `-`).
pub(crate) fn read_spec(ctx: &mut Ctx<'_>, spec: &str) -> Result<Value, CliError> {
    let bytes = ctx.read_input(spec)?;
    serde_json::from_slice(&bytes).map_err(|e| CliError::usage(format!("--spec is not JSON: {e}")))
}

/// Checks a body, confirms, sends it without `If-Match` and prints the answer.
pub(crate) async fn create(
    ctx: &mut Ctx<'_>,
    op_id: &str,
    body: &Value,
    what: &str,
    render: Option<&dyn Fn(&Value) -> Table>,
) -> Result<Response, CliError> {
    let op = ctx.op(op_id)?;
    let call = Call::new(op).json(body);
    call.check(ctx.contract)?;
    ctx.confirm(what)?;
    let resp = send(ctx, &call).await?;
    print_object(ctx, &resp, render)?;
    Ok(resp)
}

/// The entity a replace or delete acts on.
pub(crate) struct ReplaceTarget<'a> {
    /// The replace or delete operation.
    pub op_id: &'a str,
    /// The read operation that serves the entity tag.
    pub get_id: &'a str,
    /// The entity's id.
    pub id: &'a str,
    /// The entity tag given on the command line.
    pub if_match: Option<&'a str>,
}

/// Checks a replace (or delete, without body), confirms, reads the entity tag unless given,
/// sends it and prints the answer.
pub(crate) async fn replace(
    ctx: &mut Ctx<'_>,
    target: ReplaceTarget<'_>,
    body: Option<&Value>,
    what: &str,
    render: Option<&dyn Fn(&Value) -> Table>,
) -> Result<Exit, CliError> {
    let ReplaceTarget {
        op_id,
        get_id,
        id,
        if_match,
    } = target;
    let op = ctx.op(op_id)?;
    let build = |tag: &str| {
        let call = Call::new(op).path("id", id).if_match(Some(tag));
        match body {
            Some(b) => call.json(b),
            None => call,
        }
    };
    build("*").check(ctx.contract)?;
    ctx.confirm(what)?;
    let tag = match if_match {
        Some(t) => normalize_etag(t),
        None => fetch_etag(ctx, get_id, &[("id", id)]).await?,
    };
    let resp = send(ctx, &build(&tag)).await?;
    print_object(ctx, &resp, render)?;
    Ok(Exit::Success)
}

/// The entity tag of a read answer: the header, or `meta.etag` / `etag` in the body.
fn etag_of(resp: &Response, v: &Value) -> Option<String> {
    resp.etag().or_else(|| {
        v.pointer("/meta/etag")
            .or_else(|| v.get("etag"))
            .and_then(Value::as_str)
            .filter(|t| t.len() <= 256 && t.bytes().all(|b| b.is_ascii_graphic()))
            .map(str::to_owned)
    })
}

/// Sets one member of a route's specification (the rest is kept as the API serves it) and
/// replaces the route with `If-Match`.
async fn set_route_member(
    ctx: &mut Ctx<'_>,
    id: &str,
    if_match: Option<&str>,
    member: &str,
    schema: &str,
    value: Value,
    what: &str,
) -> Result<Exit, CliError> {
    // The member is checked before anything is read: a bad value costs no request.
    if !value.is_null() {
        let v = ctx.contract.validator();
        let problems = v.validate(
            &json!({ "$ref": format!("#/components/schemas/{schema}") }),
            &value,
        );
        if !problems.is_empty() {
            return Err(CliError::Usage(format!(
                "the {member} does not match the contract:\n  {}",
                problems
                    .iter()
                    .map(|p| crate::output::sanitize::sanitize(p))
                    .collect::<Vec<_>>()
                    .join("\n  ")
            )));
        }
    }
    let get = ctx.op("getNotificationRoute")?;
    let put = ctx.op("replaceNotificationRoute")?;
    let resp = send(ctx, &Call::new(get).path("id", id)).await?;
    let view = resp.json()?;
    let mut spec = view
        .get("spec")
        .filter(|s| s.is_object())
        .cloned()
        .ok_or_else(|| {
            CliError::Network("getNotificationRoute returned no specification".to_owned())
        })?;
    if let Value::Object(m) = &mut spec {
        m.insert(member.to_owned(), value);
    }
    let tag = match if_match {
        Some(t) => normalize_etag(t),
        None => etag_of(&resp, &view).ok_or_else(|| {
            CliError::Network("getNotificationRoute returned no entity tag".to_owned())
        })?,
    };
    let call = Call::new(put)
        .path("id", id)
        .if_match(Some(&tag))
        .json(&spec);
    call.check(ctx.contract)?;
    ctx.confirm(what)?;
    let r = send(ctx, &call).await?;
    print_object(ctx, &r, Some(&route_table))?;
    Ok(Exit::Success)
}

/// `rsh routes`.
pub async fn routes(ctx: &mut Ctx<'_>, c: RoutesCmd) -> Result<Exit, CliError> {
    const COLS: &[(&str, &str)] = &[
        ("id", "/id"),
        ("name", "/spec/name"),
        ("channel", "/spec/channel"),
        ("min severity", "/spec/min_severity"),
        ("enabled", "/spec/enabled"),
        ("notify on", "/spec/notify_on"),
        ("integration", "/spec/integration"),
        ("rules", "/spec/rules"),
    ];
    fn rate(v: &Value) -> String {
        rate_summary(v.get("spec").unwrap_or(&Value::Null))
    }
    fn digest(v: &Value) -> String {
        digest_summary(v.get("spec").unwrap_or(&Value::Null))
    }
    match c {
        RoutesCmd::Ls(l) => {
            list_rows(
                ctx,
                "listNotificationRoutes",
                &l,
                COLS,
                &[("rate limit", rate), ("digest", digest)],
            )
            .await
        }
        RoutesCmd::Get { id } => get_view(ctx, "getNotificationRoute", &id, &route_table).await,
        RoutesCmd::Create { spec } => {
            let body = read_spec(ctx, &spec)?;
            let name = crate::output::sanitize::sanitize_clip(
                body.get("name").and_then(Value::as_str).unwrap_or(""),
                64,
            );
            create(
                ctx,
                "createNotificationRoute",
                &body,
                &format!("create notification route `{name}`"),
                Some(&route_table),
            )
            .await?;
            Ok(Exit::Success)
        }
        RoutesCmd::Replace(ReplaceArgs { id, spec, if_match }) => {
            let body = read_spec(ctx, &spec)?;
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "replaceNotificationRoute",
                    get_id: "getNotificationRoute",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                Some(&body),
                &format!("replace notification route {id}"),
                Some(&route_table),
            )
            .await
        }
        RoutesCmd::Delete(DeleteArgs { id, if_match }) => {
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "deleteNotificationRoute",
                    get_id: "getNotificationRoute",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                None,
                &format!("delete notification route {id}"),
                None,
            )
            .await
        }
        RoutesCmd::RateLimit(RateLimitArgs {
            id,
            max,
            per,
            overflow,
            exempt_min_severity,
            clear,
            if_match,
        }) => {
            let (value, what) = if clear {
                (Value::Null, format!("remove the rate limit of route {id}"))
            } else {
                let v = object(vec![
                    ("max", max.map(Value::from)),
                    ("per", per.map(Value::from)),
                    ("overflow", overflow.map(Value::from)),
                    ("exempt_min_severity", exempt_min_severity.map(Value::from)),
                ]);
                let what = format!(
                    "rate-limit route {id} to {}",
                    rate_summary(&json!({ "rate_limit": v }))
                );
                (v, what)
            };
            set_route_member(
                ctx,
                &id,
                if_match.as_deref(),
                "rate_limit",
                "RouteRateLimit",
                value,
                &what,
            )
            .await
        }
        RoutesCmd::Digest(DigestArgs {
            id,
            every,
            immediate_min_severity,
            max_items,
            clear,
            if_match,
        }) => {
            let (value, what) = if clear {
                (Value::Null, format!("remove the digest of route {id}"))
            } else {
                let v = object(vec![
                    ("every", every.map(Value::from)),
                    (
                        "immediate_min_severity",
                        immediate_min_severity.map(Value::from),
                    ),
                    ("max_items", max_items.map(Value::from)),
                ]);
                let what = format!(
                    "digest route {id}: {}",
                    digest_summary(&json!({ "digest": v }))
                );
                (v, what)
            };
            set_route_member(
                ctx,
                &id,
                if_match.as_deref(),
                "digest",
                "RouteDigest",
                value,
                &what,
            )
            .await
        }
    }
}

fn non_empty<T: serde::Serialize>(v: Vec<T>) -> Option<Value> {
    (!v.is_empty()).then(|| json!(v))
}

/// The `MaintenanceWindow` body of `rsh maintenance create` options.
fn window_body(a: MaintenanceArgs) -> Value {
    let calendar = a.at.map(|at| {
        object(vec![
            ("at", Some(Value::from(at))),
            ("duration", a.duration.map(Value::from)),
            ("weekdays", non_empty(a.weekdays)),
            ("nth", non_empty(a.nth)),
            ("days", non_empty(a.days)),
            ("months", non_empty(a.months)),
            ("utc_offset", a.utc_offset.map(Value::from)),
        ])
    });
    object(vec![
        ("reason", a.reason.map(Value::from)),
        ("start", a.start.map(Value::from)),
        ("end", a.end.map(Value::from)),
        ("decoys", non_empty(a.decoys)),
        ("sensors", non_empty(a.sensors)),
        ("sensor_groups", non_empty(a.sensor_groups)),
        ("max_severity", a.max_severity.map(Value::from)),
        ("repeat_every", a.repeat_every.map(Value::from)),
        ("until", a.until.map(Value::from)),
        ("calendar", calendar),
    ])
}

/// What a window holds back, for the confirmation.
fn window_scope(body: &Value) -> String {
    let n = |k: &str| body.get(k).and_then(Value::as_array).map_or(0, Vec::len);
    let ceiling = match body.get("max_severity").and_then(Value::as_str) {
        Some(s) => format!("up to {}", crate::output::sanitize::sanitize_clip(s, 32)),
        None => "of every severity".to_owned(),
    };
    format!(
        "alerts {ceiling} from {} decoy(s), {} sensor(s) and {} sensor group(s)",
        n("decoys"),
        n("sensors"),
        n("sensor_groups")
    )
}

/// `rsh maintenance`.
pub async fn maintenance(ctx: &mut Ctx<'_>, c: MaintenanceCmd) -> Result<Exit, CliError> {
    const COLS: &[(&str, &str)] = &[
        ("id", "/id"),
        ("start", "/spec/start"),
        ("end", "/spec/end"),
        ("max severity", "/spec/max_severity"),
        ("decoys", "/spec/decoys"),
        ("sensors", "/spec/sensors"),
        ("sensor groups", "/spec/sensor_groups"),
        ("reason", "/spec/reason"),
    ];
    fn recurrence(v: &Value) -> String {
        recurrence_summary(v.get("spec").unwrap_or(&Value::Null))
    }
    match c {
        MaintenanceCmd::Ls(l) => {
            list_rows(
                ctx,
                "listMaintenanceWindows",
                &l,
                COLS,
                &[("recurrence", recurrence)],
            )
            .await
        }
        MaintenanceCmd::Get { id } => {
            get_view(ctx, "getMaintenanceWindow", &id, &window_table).await
        }
        MaintenanceCmd::Create(a) => {
            let body = match a.spec.clone() {
                Some(spec) => read_spec(ctx, &spec)?,
                None => window_body(a),
            };
            let what = format!(
                "create a maintenance window holding back {}",
                window_scope(&body)
            );
            create(
                ctx,
                "createMaintenanceWindow",
                &body,
                &what,
                Some(&window_table),
            )
            .await?;
            Ok(Exit::Success)
        }
        MaintenanceCmd::Replace(ReplaceArgs { id, spec, if_match }) => {
            let body = read_spec(ctx, &spec)?;
            let what = format!(
                "replace maintenance window {id}, holding back {}",
                window_scope(&body)
            );
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "replaceMaintenanceWindow",
                    get_id: "getMaintenanceWindow",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                Some(&body),
                &what,
                Some(&window_table),
            )
            .await
        }
        MaintenanceCmd::Delete(DeleteArgs { id, if_match }) => {
            replace(
                ctx,
                ReplaceTarget {
                    op_id: "deleteMaintenanceWindow",
                    get_id: "getMaintenanceWindow",
                    id: &id,
                    if_match: if_match.as_deref(),
                },
                None,
                &format!("delete maintenance window {id}"),
                None,
            )
            .await
        }
    }
}

fn report_table(v: &Value) -> Table {
    let mut t = Table::new(["field", "value"]);
    for (label, ptr) in [
        ("id", "/id"),
        ("kind", "/kind"),
        ("title", "/title"),
        ("subject", "/subject"),
        ("format", "/format"),
        ("period from", "/period/from"),
        ("period to", "/period/to"),
        ("include internals", "/include_internals"),
        ("redactions", "/redactions"),
        ("schedule", "/schedule_id"),
        ("requested by", "/requested_by"),
        ("requested", "/requested_at"),
        ("job", "/job"),
        ("state", "/status/state"),
        ("detail", "/status/detail"),
        ("finished", "/status/finished_at"),
        ("output media type", "/status/output/media_type"),
        ("output size", "/status/output/size"),
        ("output sha256", "/status/output/sha256"),
        ("revision", "/revision"),
        ("etag", "/etag"),
    ] {
        t.row(vec![label.to_owned(), table::at(v, ptr)]);
    }
    t
}

/// `rsh reports`.
pub async fn reports(ctx: &mut Ctx<'_>, c: ReportsCmd) -> Result<Exit, CliError> {
    match c {
        ReportsCmd::Ls(l) => list_rows(ctx, "listReports", &l, REPORT_COLS, &[]).await,
        ReportsCmd::Get { id } => {
            let op = ctx.op("getReport")?;
            let resp = send(ctx, &Call::new(op).path("id", &id)).await?;
            print_object(ctx, &resp, Some(&report_table))?;
            Ok(Exit::Success)
        }
        ReportsCmd::Create {
            kind,
            format,
            subject,
            title,
            from,
            to,
            include_internals,
        } => {
            let body = object(vec![
                ("kind", Some(Value::from(kind))),
                ("format", format.map(|f| Value::from(f.as_str()))),
                ("subject", subject.map(Value::from)),
                ("title", title.map(Value::from)),
                ("from", from.map(Value::from)),
                ("to", to.map(Value::from)),
                (
                    "include_internals",
                    include_internals.then_some(Value::Bool(true)),
                ),
            ]);
            let op = ctx.op("createReport")?;
            let call = Call::new(op).json(&body);
            call.check(ctx.contract)?;
            let resp = send(ctx, &call).await?;
            print_object(ctx, &resp, Some(&report_table))?;
            if !ctx.out.is_json()
                && let Ok(v) = resp.json()
                && let Some(id) = v.get("id").and_then(Value::as_str)
            {
                ctx.out.note(&format!(
                    "follow it with `rsh reports get {id}`; once its state is `ready`, `rsh \
                     reports download {id} --out PATH`"
                ));
            }
            Ok(Exit::Success)
        }
        ReportsCmd::Download { id, out, force } => {
            let get = ctx.op("getReport")?;
            let resp = send(ctx, &Call::new(get).path("id", &id)).await?;
            let v = resp.json()?;
            let state = v
                .pointer("/status/state")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if state != "ready" {
                let detail = v
                    .pointer("/status/detail")
                    .and_then(Value::as_str)
                    .map(|d| format!(": {}", crate::output::sanitize::sanitize_clip(d, 200)))
                    .unwrap_or_default();
                return Err(CliError::local(format!(
                    "report {id} has no output to download: its rendering is `{}`{detail}",
                    crate::output::sanitize::sanitize_clip(state, 32)
                )));
            }
            let sha = v
                .pointer("/status/output/sha256")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase)
                .filter(|s| is_sha256(s))
                .ok_or_else(|| {
                    CliError::Network("the report's output has no valid SHA-256".to_owned())
                })?;
            let media = v
                .pointer("/status/output/media_type")
                .and_then(Value::as_str)
                .unwrap_or("");
            let media = crate::output::sanitize::sanitize_clip(media, 80);
            // The bytes are fetched by digest and checked against it; the file is the one the
            // operator named, whatever name the server would suggest.
            let op = ctx.op("downloadObject")?;
            download(ctx, &Call::new(op).path("sha256", &sha), &out, force).await?;
            ctx.out.note(&format!(
                "report {id}: {media} output; written as data, not opened"
            ));
            Ok(Exit::Success)
        }
        ReportsCmd::Schedules(l) => {
            list_rows(ctx, "listReportSchedules", &l, SCHEDULE_COLS, &[]).await
        }
        ReportsCmd::Schedule {
            name,
            kind,
            cadence,
            hour,
            format,
            weekday,
            day_of_month,
            recipients,
            subject,
            include_internals,
            disabled,
        } => {
            let n = recipients.len();
            let body = object(vec![
                ("name", Some(Value::from(name))),
                ("kind", Some(Value::from(kind.clone()))),
                ("cadence", Some(Value::from(cadence.clone()))),
                ("hour_utc", Some(Value::from(hour))),
                ("format", format.map(|f| Value::from(f.as_str()))),
                ("weekday", weekday.map(Value::from)),
                ("day_of_month", day_of_month.map(Value::from)),
                ("recipients", non_empty(recipients)),
                ("subject", subject.map(Value::from)),
                (
                    "include_internals",
                    include_internals.then_some(Value::Bool(true)),
                ),
                ("enabled", disabled.then_some(Value::Bool(false))),
            ]);
            let what = format!(
                "schedule {} `{}` reports for {n} recipient(s)",
                crate::output::sanitize::sanitize_clip(&cadence, 16),
                crate::output::sanitize::sanitize_clip(&kind, 32)
            );
            create(ctx, "createReportSchedule", &body, &what, None).await?;
            Ok(Exit::Success)
        }
        other => super::content::schedule_changes(ctx, other).await,
    }
}

/// `rsh admin`.
pub async fn admin(ctx: &mut Ctx<'_>, c: AdminCmd) -> Result<Exit, CliError> {
    match c {
        AdminCmd::ApiKeys(c) => super::platform::api_keys(ctx, c).await,
        AdminCmd::Grants(c) => super::platform::grants(ctx, c).await,
        AdminCmd::Integrations(c) => super::platform::integrations(ctx, c).await,
        AdminCmd::Retention(c) => super::platform::retention(ctx, c).await,
        AdminCmd::Quarantines { code, limit } => {
            let op = ctx.op("listQuarantines")?;
            let limit = limit.map(|n| n.to_string());
            let call = Call::new(op)
                .query_opt("code", code.as_deref())
                .query_opt("limit", limit.as_deref());
            let resp = send(ctx, &call).await?;
            if ctx.out.is_json() {
                ctx.out.json_body(&resp.body)?;
                return Ok(Exit::Success);
            }
            let v = resp.json()?;
            let empty: Vec<Value> = Vec::new();
            let codes = v.get("codes").and_then(Value::as_array).unwrap_or(&empty);
            let items = v.get("items").and_then(Value::as_array).unwrap_or(&empty);
            if codes.is_empty() {
                ctx.out.note("nothing is quarantined");
                return Ok(Exit::Success);
            }
            ctx.out.table(&table::columns(
                codes,
                &[("code", "/code"), ("count", "/count")],
            ))?;
            if !items.is_empty() {
                ctx.out.line("")?;
                ctx.out.table(&table::columns(
                    items,
                    &[
                        ("quarantined", "/quarantined_at"),
                        ("stage", "/stage"),
                        ("code", "/code"),
                        ("detail", "/detail"),
                        ("producer", "/producer"),
                        ("stream", "/stream"),
                        ("sequence", "/stream_sequence"),
                        ("subject", "/subject"),
                        ("payload sha256", "/payload_sha256"),
                        ("payload bytes", "/payload_len"),
                    ],
                ))?;
            }
            ctx.out
                .note("payloads stay in the dead-letter stream and are never served");
            Ok(Exit::Success)
        }
        AdminCmd::RebuildRollups { from, to, reason } => {
            let body = json!({ "from": from, "to": to, "reason": reason });
            let what = format!(
                "rebuild every roll-up over the UTC days from {} to {}",
                crate::output::sanitize::sanitize_clip(&from, 40),
                crate::output::sanitize::sanitize_clip(&to, 40)
            );
            create(ctx, "rebuildRollups", &body, &what, None).await?;
            Ok(Exit::Success)
        }
    }
}
