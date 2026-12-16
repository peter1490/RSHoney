//! Declarative fleet definitions: `rsh fleet plan|apply|schema|new-id`.
//!
//! `plan` reads the API state and prints the difference with the definition: objects to create,
//! objects to replace (only the members the definition declares), decoy lifecycle changes,
//! two-person approval requests to file, and deletions (only with `--prune`, only for the kinds
//! the definition declares). `apply` makes the same plan, asks for confirmation, then executes
//! it in order with `If-Match` on every replace and delete, and stops at the first refusal.
//!
//! Two-person changes are never worked around. A decoy change that widens internet exposure or
//! changes the egress or twin policy is not sent as a replace: it is filed as an approval
//! request (`createApproval`, which needs `--reason`), reported as pending with its id, and the
//! decoy's lifecycle change waits. A new decoy is created the way the API requires (draft, `lab`
//! exposure when internet-facing is wanted, default egress and twin policy, as the API's own
//! campaign templates do) and the approval request follows. Requests for the same decoy are
//! filed one at a time, because executing one makes the others stale. A second `apply` finds the
//! open request and files nothing new. When the API itself answers `approval_required`, `apply`
//! stops and exits 4 without retrying in any other form.

pub mod compare;
pub mod def;

use std::collections::{BTreeSet, HashMap};

use serde_json::{Map, Value, json};

use crate::Ctx;
use crate::cli::FleetCmd;
use crate::client::Response;
use crate::commands::{Call, fetch_list, send};
use crate::exit::{CliError, Exit};
use crate::output::OutputFormat;
use crate::output::sanitize::{sanitize, sanitize_clip};
use compare::{FieldChange, changed_fields, same};
use def::{Definition, KINDS, Kind};

/// Exposure classes that face the internet (widening to one needs `decoy.exposure`).
pub const INTERNET_FACING: [&str; 2] = ["external_unattributed", "external_branded"];
/// Exposure a new decoy is created with when the definition wants it internet-facing.
pub const STAGED_EXPOSURE: &str = "lab";
/// Most objects of one kind read from the API.
const MAX_EXISTING: usize = 1_000_000;

/// An object as the API serves it.
#[derive(Clone, Debug)]
struct Existing {
    spec: Map<String, Value>,
    etag: Option<String>,
}

/// State of a two-person change in the plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateState {
    /// A request will be filed.
    File,
    /// A matching request is open (pending or approved).
    Open {
        /// Its id.
        id: String,
        /// `pending` or `approved`.
        status: String,
    },
    /// Another request for the same kind and decoy is open, for a different change.
    Conflict {
        /// Its id.
        id: String,
    },
    /// Waits for an earlier request of the same decoy.
    Blocked,
}

/// A two-person change of a decoy.
#[derive(Clone, Debug)]
pub struct Gate {
    /// Decoy id.
    pub key: String,
    /// Approval kind (`decoy.exposure`…).
    pub kind: &'static str,
    /// Decoy member changed.
    pub field: &'static str,
    /// Current (or staged) value.
    pub from: Value,
    /// Declared value.
    pub to: Value,
    /// The approval request's `change`.
    pub change: Value,
    /// Where it stands.
    pub state: GateState,
}

/// One step of a plan.
#[derive(Clone, Debug)]
pub enum Step {
    /// Create an object.
    Create {
        /// Kind.
        kind: &'static Kind,
        /// Key.
        key: String,
        /// Body sent.
        body: Value,
        /// Members created with a staged value (two-person changes follow).
        staged: Vec<String>,
    },
    /// Replace an object.
    Replace {
        /// Kind.
        kind: &'static Kind,
        /// Key.
        key: String,
        /// Entity tag read.
        etag: Option<String>,
        /// Body sent (the API's object with the declared members).
        body: Value,
        /// Declared members that differ.
        changes: Vec<FieldChange>,
    },
    /// A two-person change.
    Approval(Gate),
    /// Change a decoy's lifecycle.
    Lifecycle {
        /// Decoy id.
        key: String,
        /// Current state.
        from: String,
        /// Target state.
        to: String,
        /// Waits for a two-person change.
        deferred: bool,
    },
    /// Delete an object (`--prune`).
    Delete {
        /// Kind.
        kind: &'static Kind,
        /// Key.
        key: String,
        /// Entity tag read.
        etag: Option<String>,
        /// A deployed decoy is retired first (its current state).
        retire_from: Option<String>,
    },
}

impl Step {
    /// Whether `apply` sends something for this step.
    pub fn is_change(&self) -> bool {
        match self {
            Step::Approval(g) => g.state == GateState::File,
            Step::Lifecycle { deferred, .. } => !deferred,
            _ => true,
        }
    }

    fn line(&self) -> String {
        match self {
            Step::Create {
                kind, key, staged, ..
            } => {
                let mut s = format!("+ create    {} {key}", kind.singular);
                if !staged.is_empty() {
                    s.push_str(&format!(" (staged: {})", staged.join(", ")));
                }
                s
            }
            Step::Replace {
                kind, key, changes, ..
            } => format!(
                "~ replace   {} {key}: {}",
                kind.singular,
                changes
                    .iter()
                    .map(|c| c.field.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Step::Approval(g) => {
                let state = match &g.state {
                    GateState::File => "two-person request to file".to_owned(),
                    GateState::Open { id, status } => format!("request {id} is {status}"),
                    GateState::Conflict { id } => {
                        format!("waits: request {id} for a different change is open")
                    }
                    GateState::Blocked => "waits for the decoy's previous request".to_owned(),
                };
                format!(
                    "! approval  decoy {}: {} {} -> {} ({state})",
                    g.key,
                    g.kind,
                    sanitize_clip(&compact(&g.from), 60),
                    sanitize_clip(&compact(&g.to), 60)
                )
            }
            Step::Lifecycle {
                key,
                from,
                to,
                deferred,
            } => format!(
                "> lifecycle decoy {key}: {from} -> {to}{}",
                if *deferred {
                    " (after the approval)"
                } else {
                    ""
                }
            ),
            Step::Delete {
                kind,
                key,
                retire_from,
                ..
            } => format!(
                "- delete    {} {key}{}",
                kind.singular,
                match retire_from {
                    Some(f) => format!(" (retire from {f} first)"),
                    None => String::new(),
                }
            ),
        }
    }

    fn json(&self) -> Value {
        match self {
            Step::Create {
                kind,
                key,
                body,
                staged,
            } => {
                json!({"action": "create", "kind": kind.name, "key": key, "body": body, "staged": staged})
            }
            Step::Replace {
                kind, key, changes, ..
            } => {
                json!({"action": "replace", "kind": kind.name, "key": key, "changes": changes})
            }
            Step::Approval(g) => {
                let (state, id) = match &g.state {
                    GateState::File => ("to_file", None),
                    GateState::Open { id, status } => (status.as_str(), Some(id.clone())),
                    GateState::Conflict { id } => ("conflict", Some(id.clone())),
                    GateState::Blocked => ("blocked", None),
                };
                json!({"action": "approval", "kind": "decoys", "key": g.key, "approval_kind": g.kind,
                       "field": g.field, "from": g.from, "to": g.to, "change": g.change,
                       "state": state, "approval_id": id})
            }
            Step::Lifecycle {
                key,
                from,
                to,
                deferred,
            } => {
                json!({"action": "lifecycle", "kind": "decoys", "key": key, "from": from, "to": to, "deferred": deferred})
            }
            Step::Delete {
                kind,
                key,
                retire_from,
                ..
            } => {
                json!({"action": "delete", "kind": kind.name, "key": key, "retire_from": retire_from})
            }
        }
    }
}

fn compact(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// A plan: steps in execution order.
#[derive(Debug, Default)]
pub struct Plan {
    /// Steps.
    pub steps: Vec<Step>,
}

impl Plan {
    /// Steps that send something.
    pub fn changes(&self) -> impl Iterator<Item = &Step> {
        self.steps.iter().filter(|s| s.is_change())
    }

    /// Steps that wait on people.
    pub fn waiting(&self) -> impl Iterator<Item = &Step> {
        self.steps.iter().filter(|s| !s.is_change())
    }

    fn json(&self) -> Value {
        let changes: Vec<Value> = self.changes().map(Step::json).collect();
        let waiting: Vec<Value> = self.waiting().map(Step::json).collect();
        json!({"changes": changes, "waiting": waiting})
    }
}

/// Quotes a value for the API's filter language.
pub fn quote(v: &str) -> String {
    let mut s = String::with_capacity(v.len() + 2);
    s.push('"');
    for c in v.chars() {
        if c == '"' || c == '\\' {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('"');
    s
}

/// Runs `rsh fleet`.
pub async fn run(ctx: &mut Ctx<'_>, cmd: FleetCmd) -> Result<Exit, CliError> {
    match cmd {
        FleetCmd::Schema => {
            let s = def::json_schema(ctx.contract);
            ctx.out.line(&crate::output::json::to_safe_json(
                &s,
                ctx.out.format != OutputFormat::Jsonl,
            ))?;
            Ok(Exit::Success)
        }
        FleetCmd::NewId { kind } => {
            let id = def::new_id(&kind)?;
            ctx.out.line(&id)?;
            Ok(Exit::Success)
        }
        FleetCmd::Plan {
            file,
            prune,
            detailed_exitcode,
        } => {
            let d = def::load(&file, ctx.contract)?;
            let plan = build_plan(ctx, &d, prune).await?;
            print_plan(ctx, &plan)?;
            if detailed_exitcode && plan.changes().next().is_some() {
                return Ok(Exit::PlanHasChanges);
            }
            Ok(Exit::Success)
        }
        FleetCmd::Apply {
            file,
            prune,
            reason,
        } => {
            let d = def::load(&file, ctx.contract)?;
            apply(ctx, &d, prune, reason.as_deref()).await
        }
    }
}

async fn read_kind(ctx: &mut Ctx<'_>, kind: &Kind) -> Result<HashMap<String, Existing>, CliError> {
    let op = ctx.op(kind.list)?;
    let r = fetch_list(ctx, Call::new(op).query("limit", "500"), true, MAX_EXISTING).await?;
    if r.truncated {
        return Err(CliError::Network(format!(
            "more than {MAX_EXISTING} {} in the API",
            kind.name
        )));
    }
    let mut out = HashMap::new();
    for raw in &r.items {
        let v: Value = serde_json::from_str(raw.get()).map_err(|e| {
            CliError::Network(format!(
                "malformed {} row: {}",
                kind.singular,
                sanitize(&e.to_string())
            ))
        })?;
        let Some(id) = v.get("id").and_then(Value::as_str) else {
            return Err(CliError::Network(format!(
                "{} returned a row without `id`",
                kind.list
            )));
        };
        let spec = v
            .get("spec")
            .and_then(Value::as_object)
            .cloned()
            .ok_or_else(|| {
                CliError::Network(format!("{} returned a row without `spec`", kind.list))
            })?;
        let etag = v
            .pointer("/meta/etag")
            .and_then(Value::as_str)
            .filter(|t| t.len() <= 256 && t.bytes().all(|b| b.is_ascii_graphic()))
            .map(str::to_owned);
        out.insert(id.to_owned(), Existing { spec, etag });
    }
    Ok(out)
}

fn default_egress() -> Value {
    json!({"mode": "deny_all"})
}

/// The two-person changes between a decoy's current (or staged) state and its declaration, in
/// the order the API checks them.
fn decoy_gates(
    ctx: &Ctx<'_>,
    key: &str,
    desired: &Map<String, Value>,
    current: &Map<String, Value>,
) -> Vec<Gate> {
    let v = ctx.contract.validator();
    let decoy = ctx.contract.schema("Decoy").cloned().unwrap_or(Value::Null);
    let mut gates = Vec::new();
    if let Some(to) = desired.get("exposure").and_then(Value::as_str) {
        let from = current
            .get("exposure")
            .and_then(Value::as_str)
            .unwrap_or("");
        if to != from && INTERNET_FACING.contains(&to) {
            gates.push(Gate {
                key: key.to_owned(),
                kind: "decoy.exposure",
                field: "exposure",
                from: json!(from),
                to: json!(to),
                change: json!({"exposure": to}),
                state: GateState::File,
            });
        }
    }
    for (field, kind, default) in [
        ("egress", "decoy.egress_policy", default_egress()),
        ("twin_policy", "decoy.twin_policy", json!({})),
    ] {
        if let Some(to) = desired.get(field) {
            let from = current.get(field).cloned().unwrap_or(default);
            let schema = v.property(&decoy, field);
            if !same(&v, schema, to, &from, 0) {
                gates.push(Gate {
                    key: key.to_owned(),
                    kind,
                    field,
                    from,
                    to: to.clone(),
                    change: json!({ field: to }),
                    state: GateState::File,
                });
            }
        }
    }
    for g in gates.iter_mut().skip(1) {
        g.state = GateState::Blocked;
    }
    gates
}

/// Finds an open request for the first gate of an existing decoy.
async fn lookup_gate(ctx: &mut Ctx<'_>, gate: &mut Gate) -> Result<(), CliError> {
    let op = ctx.op("listApprovals")?;
    let q = format!(
        "object_id:{} kind:{} (status:pending OR status:approved)",
        quote(&gate.key),
        quote(gate.kind)
    );
    let call = Call::new(op).query("q", &q).query("limit", "100");
    let r = match fetch_list(ctx, call, true, 1000).await {
        Ok(r) => r,
        // Without the right to read requests, filing is attempted and the API decides.
        Err(CliError::Api(p)) if p.code == "forbidden" || p.code == "human_required" => {
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let v = ctx.contract.validator();
    let mut conflict: Option<String> = None;
    for raw in &r.items {
        let Ok(item) = serde_json::from_str::<Value>(raw.get()) else {
            continue;
        };
        let status = item
            .get("effective_status")
            .or_else(|| item.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if status != "pending" && status != "approved" {
            continue;
        }
        if item.get("object_id").and_then(Value::as_str) != Some(gate.key.as_str())
            || item.get("kind").and_then(Value::as_str) != Some(gate.kind)
        {
            continue;
        }
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        let change = item.get("change").cloned().unwrap_or(Value::Null);
        if same(&v, None, &gate.change, &change, 0) {
            gate.state = GateState::Open {
                id: id.to_owned(),
                status: status.to_owned(),
            };
            return Ok(());
        }
        conflict.get_or_insert_with(|| id.to_owned());
    }
    if let Some(id) = conflict {
        gate.state = GateState::Conflict { id };
    }
    Ok(())
}

/// Builds the plan for a definition against the API's state.
pub async fn build_plan(ctx: &mut Ctx<'_>, d: &Definition, prune: bool) -> Result<Plan, CliError> {
    let mut existing: HashMap<&'static str, HashMap<String, Existing>> = HashMap::new();
    for (kind, _) in &d.kinds {
        let found = read_kind(ctx, kind).await?;
        existing.insert(kind.name, found);
    }
    let v = ctx.contract.validator();
    let mut steps: Vec<Step> = Vec::new();
    let mut gate_steps: Vec<Step> = Vec::new();
    let mut lifecycle_steps: Vec<Step> = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    for (kind, objects) in &d.kinds {
        let schema = ctx
            .contract
            .schema(kind.schema)
            .cloned()
            .unwrap_or(Value::Null);
        let have = existing.get(kind.name).cloned().unwrap_or_default();
        for o in objects {
            let mut gates: Vec<Gate> = Vec::new();
            let current_lifecycle: String;
            match have.get(&o.key) {
                None => {
                    let mut body = o.spec.clone();
                    let mut staged = Vec::new();
                    if kind.is_decoy() {
                        body.remove("approvals");
                        body.insert("lifecycle".into(), json!("draft"));
                        let mut current = Map::new();
                        let wanted = o.spec.get("exposure").and_then(Value::as_str).unwrap_or("");
                        if INTERNET_FACING.contains(&wanted) {
                            body.insert("exposure".into(), json!(STAGED_EXPOSURE));
                            current.insert("exposure".into(), json!(STAGED_EXPOSURE));
                            staged.push(format!("exposure {STAGED_EXPOSURE}"));
                        } else {
                            current.insert("exposure".into(), json!(wanted));
                        }
                        gates = decoy_gates(ctx, &o.key, &o.spec, &current);
                        for g in &gates {
                            if g.field != "exposure" {
                                body.remove(g.field);
                                staged.push(format!("{} default", g.field));
                            }
                        }
                    }
                    current_lifecycle = "draft".to_owned();
                    steps.push(Step::Create {
                        kind,
                        key: o.key.clone(),
                        body: Value::Object(body),
                        staged,
                    });
                }
                Some(cur) => {
                    let mut skip: Vec<&str> = Vec::new();
                    if kind.is_decoy() {
                        gates = decoy_gates(ctx, &o.key, &o.spec, &cur.spec);
                        skip.extend(["lifecycle", "approvals", "egress", "twin_policy"]);
                        if gates.iter().any(|g| g.field == "exposure") {
                            skip.push("exposure");
                        }
                        if let Some(first) = gates.first_mut() {
                            lookup_gate(ctx, first).await?;
                        }
                    }
                    let changes = changed_fields(&v, &schema, &o.spec, &cur.spec, &skip);
                    if !changes.is_empty() {
                        let mut body = cur.spec.clone();
                        for (k, val) in &o.spec {
                            if !skip.contains(&k.as_str()) {
                                body.insert(k.clone(), val.clone());
                            }
                        }
                        steps.push(Step::Replace {
                            kind,
                            key: o.key.clone(),
                            etag: cur.etag.clone(),
                            body: Value::Object(body),
                            changes,
                        });
                    }
                    current_lifecycle = cur
                        .spec
                        .get("lifecycle")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                }
            }
            if kind.is_decoy() {
                let deferred = !gates.is_empty();
                for g in gates {
                    gate_steps.push(Step::Approval(g));
                }
                if let Some(to) = o.spec.get("lifecycle").and_then(Value::as_str)
                    && to != current_lifecycle
                {
                    let converging = matches!(
                        (current_lifecycle.as_str(), to),
                        ("deploying", "active") | ("retiring", "retired")
                    );
                    if to == "draft" {
                        problems.push(format!(
                            "decoy {}: a {} decoy cannot return to draft",
                            o.key, current_lifecycle
                        ));
                    } else if !converging {
                        lifecycle_steps.push(Step::Lifecycle {
                            key: o.key.clone(),
                            from: current_lifecycle.clone(),
                            to: to.to_owned(),
                            deferred,
                        });
                    }
                }
            }
        }
    }
    if !problems.is_empty() {
        return Err(CliError::Usage(format!(
            "the definition cannot be reached:\n  {}",
            problems
                .iter()
                .map(|p| sanitize(p))
                .collect::<Vec<_>>()
                .join("\n  ")
        )));
    }
    steps.extend(gate_steps);
    steps.extend(lifecycle_steps);
    if prune {
        for kind in KINDS.iter().rev() {
            let Some(objects) = d.objects(kind) else {
                continue;
            };
            let declared: BTreeSet<&str> = objects.iter().map(|o| o.key.as_str()).collect();
            let Some(have) = existing.get(kind.name) else {
                continue;
            };
            let mut extra: Vec<(&String, &Existing)> = have
                .iter()
                .filter(|(k, _)| !declared.contains(k.as_str()))
                .collect();
            extra.sort_by(|a, b| a.0.cmp(b.0));
            for (key, cur) in extra {
                let retire_from = if kind.is_decoy() {
                    cur.spec
                        .get("lifecycle")
                        .and_then(Value::as_str)
                        .filter(|l| *l != "draft" && *l != "retired")
                        .map(str::to_owned)
                } else {
                    None
                };
                steps.push(Step::Delete {
                    kind,
                    key: key.clone(),
                    etag: cur.etag.clone(),
                    retire_from,
                });
            }
        }
    }
    Ok(Plan { steps })
}

fn print_plan(ctx: &mut Ctx<'_>, plan: &Plan) -> Result<(), CliError> {
    if ctx.out.is_json() {
        return ctx.out.json_value(&plan.json());
    }
    let changes: Vec<String> = plan.changes().map(Step::line).collect();
    let waiting: Vec<String> = plan.waiting().map(Step::line).collect();
    if changes.is_empty() {
        ctx.out.line("No changes.")?;
    } else {
        for l in &changes {
            ctx.out.line(&sanitize(l))?;
        }
        ctx.out.line(&format!("{} change(s).", changes.len()))?;
    }
    if !waiting.is_empty() {
        ctx.out.line("Waiting on people:")?;
        for l in &waiting {
            ctx.out.line(&sanitize(&format!("  {l}")))?;
        }
    }
    Ok(())
}

fn etag_of(resp: &Response) -> Option<String> {
    resp.etag().or_else(|| {
        let v: Value = serde_json::from_slice(&resp.body).ok()?;
        v.pointer("/meta/etag")
            .or_else(|| v.pointer("/decoy/meta/etag"))
            .and_then(Value::as_str)
            .filter(|t| t.len() <= 256 && t.bytes().all(|b| b.is_ascii_graphic()))
            .map(str::to_owned)
    })
}

fn need_etag(etag: Option<&String>, kind: &Kind, key: &str) -> Result<String, CliError> {
    etag.cloned().ok_or_else(|| {
        CliError::Network(format!(
            "the API gave no entity tag for {} {}; nothing more was sent",
            kind.singular,
            sanitize(key)
        ))
    })
}

/// A two-person change left waiting by `apply`.
#[derive(Clone, Debug, serde::Serialize)]
struct Pending {
    decoy: String,
    approval_kind: String,
    approval_id: Option<String>,
    status: String,
}

async fn apply(
    ctx: &mut Ctx<'_>,
    d: &Definition,
    prune: bool,
    reason: Option<&str>,
) -> Result<Exit, CliError> {
    let plan = build_plan(ctx, d, prune).await?;
    let n = plan.changes().count();
    if !ctx.out.is_json() {
        print_plan(ctx, &plan)?;
    }
    let files_requests = plan
        .changes()
        .any(|s| matches!(s, Step::Approval(g) if g.state == GateState::File));
    if files_requests && reason.is_none_or(|r| r.trim().is_empty()) {
        return Err(CliError::usage(
            "this plan files two-person approval requests: pass --reason (1-1000 characters)",
        ));
    }
    let mut done: Vec<Value> = Vec::new();
    let mut pending: Vec<Pending> = Vec::new();
    if n > 0 {
        ctx.confirm(&format!("apply {n} change(s) to the fleet"))?;
    }
    let decoys: &'static Kind = KINDS
        .iter()
        .find(|k| k.is_decoy())
        .ok_or_else(|| CliError::local("no decoy kind"))?;
    let mut etags: HashMap<(String, String), String> = HashMap::new();
    for step in &plan.steps {
        let outcome = run_step(
            ctx,
            step,
            reason.unwrap_or(""),
            &mut etags,
            &mut pending,
            decoys,
        )
        .await;
        match outcome {
            Ok(true) => {
                if !ctx.out.is_json() {
                    ctx.out.note(&format!("ok  {}", step.line()));
                }
                done.push(step.json());
            }
            Ok(false) => {}
            Err(e) => {
                if ctx.out.is_json() {
                    ctx.out.json_value(
                        &json!({"applied": done, "failed": step.json(), "pending": pending}),
                    )?;
                } else {
                    ctx.out.note(&format!("stopped at: {}", step.line()));
                    ctx.out.note(&format!(
                        "{} step(s) were applied before the stop",
                        done.len()
                    ));
                }
                return Err(e);
            }
        }
    }
    if ctx.out.is_json() {
        ctx.out
            .json_value(&json!({"applied": done, "pending": pending}))?;
    } else if !pending.is_empty() {
        ctx.out
            .note("Pending two-person approvals (the changes were not made):");
        for p in &pending {
            ctx.out.note(&format!(
                "  decoy {}: {} {} ({})",
                p.decoy,
                p.approval_kind,
                p.approval_id.as_deref().unwrap_or("no request filed"),
                p.status
            ));
        }
    }
    if pending.is_empty() {
        Ok(Exit::Success)
    } else {
        Ok(Exit::ApprovalPending)
    }
}

/// Executes one step. `Ok(true)`: something was sent and accepted.
async fn run_step(
    ctx: &mut Ctx<'_>,
    step: &Step,
    reason: &str,
    etags: &mut HashMap<(String, String), String>,
    pending: &mut Vec<Pending>,
    decoys: &'static Kind,
) -> Result<bool, CliError> {
    match step {
        Step::Create {
            kind, key, body, ..
        } => {
            let op = ctx.op(kind.create)?;
            let resp = send(ctx, &Call::new(op).json(body)).await?;
            if let Some(t) = etag_of(&resp) {
                etags.insert((kind.name.to_owned(), key.clone()), t);
            }
            Ok(true)
        }
        Step::Replace {
            kind,
            key,
            etag,
            body,
            ..
        } => {
            let op = ctx.op(kind.replace)?;
            let tag = need_etag(etag.as_ref(), kind, key)?;
            let resp = send(
                ctx,
                &Call::new(op)
                    .path("id", key)
                    .if_match(Some(&tag))
                    .json(body),
            )
            .await?;
            if let Some(t) = etag_of(&resp) {
                etags.insert((kind.name.to_owned(), key.clone()), t);
            }
            Ok(true)
        }
        Step::Approval(g) => {
            match &g.state {
                GateState::File => {
                    let op = ctx.op("createApproval")?;
                    let body = json!({"kind": g.kind, "object_id": g.key, "change": g.change, "reason": reason});
                    match send(ctx, &Call::new(op).json(&body)).await {
                        Ok(resp) => {
                            let id = resp.json().ok().and_then(|v| {
                                v.get("id").and_then(Value::as_str).map(str::to_owned)
                            });
                            pending.push(Pending {
                                decoy: g.key.clone(),
                                approval_kind: g.kind.to_owned(),
                                approval_id: id,
                                status: "pending: filed now".to_owned(),
                            });
                            Ok(true)
                        }
                        Err(CliError::Api(p)) if p.code == "human_required" => {
                            pending.push(Pending {
                            decoy: g.key.clone(),
                            approval_kind: g.kind.to_owned(),
                            approval_id: None,
                            status: format!(
                                "a person must file it (API keys cannot): rsh approvals request --kind {} \
                                 --object {} --change @FILE --reason …",
                                g.kind, g.key
                            ),
                        });
                            Ok(false)
                        }
                        Err(e) => Err(e),
                    }
                }
                GateState::Open { id, status } => {
                    pending.push(Pending {
                    decoy: g.key.clone(),
                    approval_kind: g.kind.to_owned(),
                    approval_id: Some(id.clone()),
                    status: if status == "approved" {
                        format!("approved: its requester executes it with `rsh approvals execute {id}`")
                    } else {
                        "pending: waits for a second approver".to_owned()
                    },
                });
                    Ok(false)
                }
                GateState::Conflict { id } => {
                    pending.push(Pending {
                        decoy: g.key.clone(),
                        approval_kind: g.kind.to_owned(),
                        approval_id: Some(id.clone()),
                        status:
                            "an open request for a different change; cancel it or let it finish"
                                .to_owned(),
                    });
                    Ok(false)
                }
                GateState::Blocked => Ok(false),
            }
        }
        Step::Lifecycle {
            key, to, deferred, ..
        } => {
            if *deferred {
                return Ok(false);
            }
            let tag = match etags.get(&(decoys.name.to_owned(), key.clone())) {
                Some(t) => t.clone(),
                None => fetch_decoy_etag(ctx, key).await?,
            };
            let op = ctx.op("setDecoyLifecycle")?;
            let resp = send(
                ctx,
                &Call::new(op)
                    .path("id", key)
                    .if_match(Some(&tag))
                    .json(&json!({"state": to})),
            )
            .await?;
            if let Some(t) = etag_of(&resp) {
                etags.insert((decoys.name.to_owned(), key.clone()), t);
            }
            Ok(true)
        }
        Step::Delete {
            kind,
            key,
            etag,
            retire_from,
        } => {
            let mut tag = need_etag(etag.as_ref(), kind, key)?;
            if retire_from.is_some() {
                let op = ctx.op("setDecoyLifecycle")?;
                let resp = send(
                    ctx,
                    &Call::new(op)
                        .path("id", key)
                        .if_match(Some(&tag))
                        .json(&json!({"state": "retired"})),
                )
                .await?;
                tag = etag_of(&resp).ok_or_else(|| {
                    CliError::Network(format!(
                        "no entity tag after retiring decoy {}",
                        sanitize(key)
                    ))
                })?;
            }
            let op = ctx.op(kind.delete)?;
            send(ctx, &Call::new(op).path("id", key).if_match(Some(&tag))).await?;
            Ok(true)
        }
    }
}

/// The entity tag of a decoy the plan read (lifecycle change without a create or replace).
async fn fetch_decoy_etag(ctx: &mut Ctx<'_>, key: &str) -> Result<String, CliError> {
    crate::commands::fetch_etag(ctx, "getDecoy", &[("id", key)]).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_filter_values() {
        assert_eq!(quote("dcy_1"), "\"dcy_1\"");
        assert_eq!(quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }

    #[test]
    fn internet_facing_classes_exist_in_the_contract() {
        let Ok(c) = crate::contract::contract() else {
            return;
        };
        let v = c.validator();
        let s = json!({"$ref": "#/components/schemas/ExposureClass"});
        for e in INTERNET_FACING.iter().chain([&STAGED_EXPOSURE]) {
            assert!(v.matches(&s, &json!(e)), "{e}");
        }
        let k = json!({"$ref": "#/components/schemas/ApprovalKind"});
        for kind in ["decoy.exposure", "decoy.egress_policy", "decoy.twin_policy"] {
            assert!(v.matches(&k, &json!(kind)), "{kind}");
        }
        let m = json!({"$ref": "#/components/schemas/EgressMode"});
        assert!(v.matches(&m, &json!("deny_all")));
    }
}
