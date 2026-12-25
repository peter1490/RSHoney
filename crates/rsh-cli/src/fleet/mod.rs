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
//!
//! Profile versions reach their declared `channel` by promotion (`development` to `canary` to
//! `fleet`, one step at a time, through the fidelity gate; a refusal stops `apply`), or by a
//! replace when the channel is `withdrawn`. Campaigns are applied once from their template; their
//! decoys are then managed as decoys. Honeytokens converge on the members `updateHoneytoken`
//! changes, are retired rather than deleted by `--prune`, and their minted values are never
//! printed. Worlds cannot be deleted through the API: `--prune` lists them as kept.

pub mod accounts;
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
use def::{CHANNELS, Definition, KINDS, Kind, Object, WITHDRAWN};

/// Exposure classes that face the internet (widening to one needs `decoy.exposure`).
pub const INTERNET_FACING: [&str; 2] = ["external_unattributed", "external_branded"];
/// Exposure a new decoy is created with when the definition wants it internet-facing.
pub const STAGED_EXPOSURE: &str = "lab";
/// Most objects of one kind read from the API.
const MAX_EXISTING: usize = 1_000_000;

/// An object as the API serves it.
#[derive(Clone, Debug)]
struct Existing {
    /// Identifier in the API's paths (the key, except for honeytokens).
    id: String,
    spec: Map<String, Value>,
    etag: Option<String>,
}

/// The objects of one kind as the API serves them.
#[derive(Clone, Debug, Default)]
struct Snapshot {
    /// By key.
    by_key: HashMap<String, Existing>,
    /// Further objects sharing a key already in `by_key` (honeytoken names are not unique).
    duplicates: Vec<(String, Existing)>,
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
    /// Replace an object (update, for honeytokens).
    Replace {
        /// Kind.
        kind: &'static Kind,
        /// Key.
        key: String,
        /// Identifier in the API's path.
        id: String,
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
    /// Promote a profile version one channel up.
    Promote {
        /// Profile version (`name@version`).
        key: String,
        /// Current channel.
        from: String,
        /// Next channel.
        to: String,
    },
    /// Instantiate a campaign template.
    Apply {
        /// Campaign key (template and personas).
        key: String,
        /// Template.
        template: String,
        /// `ApplyTemplate` body (`reason` filled from `--reason` when absent).
        body: Value,
    },
    /// Delete an object (`--prune`).
    Delete {
        /// Kind.
        kind: &'static Kind,
        /// Key.
        key: String,
        /// Identifier in the API's path.
        id: String,
        /// Entity tag read.
        etag: Option<String>,
        /// A deployed decoy is retired first (its current state).
        retire_from: Option<String>,
    },
    /// An undeclared object `--prune` leaves in place.
    Keep {
        /// Kind.
        kind: &'static Kind,
        /// Key.
        key: String,
        /// Why.
        reason: &'static str,
    },
}

impl Step {
    /// Whether `apply` sends something for this step.
    pub fn is_change(&self) -> bool {
        match self {
            Step::Approval(g) => g.state == GateState::File,
            Step::Lifecycle { deferred, .. } => !deferred,
            Step::Keep { .. } => false,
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
                "~ {}   {} {key}: {}",
                if kind.is_honeytoken() {
                    "update "
                } else {
                    "replace"
                },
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
            Step::Promote { key, from, to } => {
                format!("^ promote   profile version {key}: {from} -> {to}")
            }
            Step::Apply { template, body, .. } => format!(
                "+ apply     campaign template {template} ({} persona(s))",
                body.get("personas")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len)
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
            Step::Keep { kind, key, reason } => {
                format!("= keep      {} {key}: {reason}", kind.singular)
            }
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
                let mut body = body.clone();
                if kind.is_persona()
                    && let Some(list) = body.get("accounts").cloned()
                    && let Some(o) = body.as_object_mut()
                {
                    o.insert("accounts".to_owned(), accounts::mask(None, &list).1);
                }
                json!({"action": "create", "kind": kind.name, "key": key, "body": body, "staged": staged})
            }
            Step::Replace {
                kind, key, changes, ..
            } => {
                let changes: Vec<FieldChange> = changes
                    .iter()
                    .map(|c| {
                        if !(kind.is_persona() && c.field == "accounts") {
                            return c.clone();
                        }
                        let (from, to) = accounts::mask(c.from.as_ref(), &c.to);
                        FieldChange {
                            field: c.field.clone(),
                            from,
                            to,
                        }
                    })
                    .collect();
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
            Step::Promote { key, from, to } => {
                json!({"action": "promote", "kind": "profiles", "key": key, "from": from, "to": to})
            }
            Step::Apply {
                key,
                template,
                body,
            } => {
                json!({"action": "apply", "kind": "campaigns", "key": key, "template": template, "body": body})
            }
            Step::Delete {
                kind,
                key,
                retire_from,
                ..
            } => {
                json!({"action": "delete", "kind": kind.name, "key": key, "retire_from": retire_from})
            }
            Step::Keep { kind, key, reason } => {
                json!({"action": "keep", "kind": kind.name, "key": key, "reason": reason})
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
    /// What the plan could not compare, and other remarks.
    pub notes: Vec<String>,
}

impl Plan {
    /// Steps that send something.
    pub fn changes(&self) -> impl Iterator<Item = &Step> {
        self.steps.iter().filter(|s| s.is_change())
    }

    /// Steps that wait on people.
    pub fn waiting(&self) -> impl Iterator<Item = &Step> {
        self.steps
            .iter()
            .filter(|s| !s.is_change() && !matches!(s, Step::Keep { .. }))
    }

    /// Undeclared objects `--prune` cannot remove.
    pub fn kept(&self) -> impl Iterator<Item = &Step> {
        self.steps.iter().filter(|s| matches!(s, Step::Keep { .. }))
    }

    fn json(&self) -> Value {
        let changes: Vec<Value> = self.changes().map(Step::json).collect();
        let waiting: Vec<Value> = self.waiting().map(Step::json).collect();
        let kept: Vec<Value> = self.kept().map(Step::json).collect();
        let mut out = json!({"changes": changes, "waiting": waiting, "kept": kept});
        if !self.notes.is_empty()
            && let Some(o) = out.as_object_mut()
        {
            o.insert("notes".to_owned(), json!(self.notes));
        }
        out
    }
}

/// Quotes a value for the API's filter language.
pub fn quote(v: &str) -> String {
    crate::filter::quote(v)
}

/// The filter of the open requests for one decoy and approval kind, checked against the
/// contract's filter grammar.
pub fn open_requests_filter(decoy: &str, kind: &str) -> Result<String, CliError> {
    let q = format!(
        "object_id:{} kind:{} (status:pending OR status:approved)",
        quote(decoy),
        quote(kind)
    );
    let summary = crate::filter::check(&q)
        .map_err(|e| CliError::local(format!("internal filter does not parse: {e}")))?;
    if summary.fields != ["object_id", "kind", "status", "status"] {
        return Err(CliError::local("internal filter has unexpected fields"));
    }
    Ok(q)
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

async fn read_kind(ctx: &mut Ctx<'_>, kind: &Kind) -> Result<Snapshot, CliError> {
    let op = ctx.op(kind.list)?;
    let r = fetch_list(ctx, Call::new(op).query("limit", "500"), true, MAX_EXISTING).await?;
    if r.truncated {
        return Err(CliError::Network(format!(
            "more than {MAX_EXISTING} {} in the API",
            kind.name
        )));
    }
    let mut out = Snapshot::default();
    // Honeytokens and campaign templates are served flat, keyed by `name`; the rest as
    // `{id, spec, meta}`.
    let flat = kind.is_honeytoken() || kind.is_campaign();
    for raw in &r.items {
        let v: Value = serde_json::from_str(raw.get()).map_err(|e| {
            CliError::Network(format!(
                "malformed {} row: {}",
                kind.singular,
                sanitize(&e.to_string())
            ))
        })?;
        if flat {
            let Some(row) = v.as_object() else {
                return Err(CliError::Network(format!(
                    "{} returned a row that is not an object",
                    kind.list
                )));
            };
            let Some(name) = row.get("name").and_then(Value::as_str) else {
                return Err(CliError::Network(format!(
                    "{} returned a row without `name`",
                    kind.list
                )));
            };
            let id = row
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or(name)
                .to_owned();
            let etag = row
                .get("etag")
                .and_then(Value::as_str)
                .filter(|t| t.len() <= 256 && t.bytes().all(|b| b.is_ascii_graphic()))
                .map(str::to_owned);
            let e = Existing {
                id,
                spec: row.clone(),
                etag,
            };
            if out.by_key.contains_key(name) {
                out.duplicates.push((name.to_owned(), e));
            } else {
                out.by_key.insert(name.to_owned(), e);
            }
            continue;
        }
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
        out.by_key.insert(
            id.to_owned(),
            Existing {
                id: id.to_owned(),
                spec,
                etag,
            },
        );
    }
    Ok(out)
}

/// Personas in use: persona id to (decoy id, its `rsh.campaign` label). A retired decoy frees
/// its persona (the API's template apply ignores it), except that a retired decoy of a campaign
/// still marks the campaign as applied, so that `apply` never brings a retired campaign back.
fn personas_in_use(decoys: &Snapshot) -> HashMap<String, (String, Option<String>)> {
    let mut out = HashMap::new();
    let mut retired = HashMap::new();
    for (key, d) in decoys
        .by_key
        .iter()
        .chain(decoys.duplicates.iter().map(|(k, e)| (k, e)))
    {
        if let Some(p) = d.spec.get("persona").and_then(Value::as_str) {
            let label = d
                .spec
                .get("labels")
                .and_then(|l| l.get("rsh.campaign"))
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map(str::to_owned);
            if d.spec.get("lifecycle").and_then(Value::as_str) == Some("retired") {
                if label.is_some() {
                    retired.insert(p.to_owned(), (key.clone(), label));
                }
            } else {
                out.insert(p.to_owned(), (key.clone(), label));
            }
        }
    }
    for (persona, use_) in retired {
        out.entry(persona).or_insert(use_);
    }
    out
}

/// What a declared campaign needs: `Some(step)` to apply it, `None` when it is in place.
fn plan_campaign(
    o: &Object,
    templates: &Snapshot,
    in_use: &HashMap<String, (String, Option<String>)>,
) -> Result<Option<Step>, String> {
    let template = o
        .spec
        .get("template")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !templates.by_key.contains_key(template) {
        return Err(format!(
            "campaign {}: no campaign template `{}` (see `rsh api listCampaignTemplates`)",
            o.key,
            sanitize_clip(template, 64)
        ));
    }
    let personas: Vec<&str> = o
        .spec
        .get("personas")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let used: Vec<(&str, &(String, Option<String>))> = personas
        .iter()
        .filter_map(|p| in_use.get(*p).map(|u| (*p, u)))
        .collect();
    if used.is_empty() {
        let mut body = o.spec.clone();
        body.remove("template");
        return Ok(Some(Step::Apply {
            key: o.key.clone(),
            template: template.to_owned(),
            body: Value::Object(body),
        }));
    }
    let campaigns: BTreeSet<Option<&str>> = used.iter().map(|(_, (_, c))| c.as_deref()).collect();
    if used.len() == personas.len() && campaigns.len() == 1 && campaigns.iter().all(Option::is_some)
    {
        return Ok(None);
    }
    let shown: Vec<String> = used
        .iter()
        .map(|(p, (decoy, _))| format!("{p} on {decoy}"))
        .collect();
    Err(format!(
        "campaign {}: some personas are already used outside one applied campaign ({}); \
         declare personas no decoy uses, or exactly those of the applied campaign",
        o.key,
        shown.join(", ")
    ))
}

/// Promotion steps from `from` to `to` (`Err` when `to` is not ahead of `from`).
fn promotions(key: &str, from: &str, to: &str) -> Result<Vec<Step>, String> {
    let pos = |c: &str| CHANNELS.iter().position(|x| *x == c);
    let (Some(a), Some(b)) = (pos(from), pos(to)) else {
        return Err(format!(
            "profile version {key}: a {from} version cannot move to {to}"
        ));
    };
    if b < a {
        return Err(format!(
            "profile version {key}: a version cannot move back from {from} to {to}; withdraw it \
             and register a new one"
        ));
    }
    Ok(CHANNELS
        .get(a..=b)
        .unwrap_or_default()
        .windows(2)
        .filter_map(|w| match w {
            [f, t] => Some(Step::Promote {
                key: key.to_owned(),
                from: (*f).to_owned(),
                to: (*t).to_owned(),
            }),
            _ => None,
        })
        .collect())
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
    let q = open_requests_filter(&gate.key, gate.kind)?;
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
    let mut snapshots: HashMap<&'static str, Snapshot> = HashMap::new();
    for (kind, _) in &d.kinds {
        let found = read_kind(ctx, kind).await?;
        snapshots.insert(kind.name, found);
    }
    // Campaigns are recognised by the decoys carrying their personas.
    let in_use = if d.kinds.iter().any(|(k, _)| k.is_campaign()) {
        let decoys = match snapshots.get("decoys") {
            Some(s) => s.clone(),
            None => {
                let kind = KINDS
                    .iter()
                    .find(|k| k.is_decoy())
                    .ok_or_else(|| CliError::local("no decoy kind"))?;
                read_kind(ctx, kind).await?
            }
        };
        personas_in_use(&decoys)
    } else {
        HashMap::new()
    };
    let existing: HashMap<&'static str, HashMap<String, Existing>> = snapshots
        .iter()
        .map(|(k, s)| (*k, s.by_key.clone()))
        .collect();
    let v = ctx.contract.validator();
    let mut steps: Vec<Step> = Vec::new();
    let mut gate_steps: Vec<Step> = Vec::new();
    let mut lifecycle_steps: Vec<Step> = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut hidden_passwords = 0usize;
    for (kind, objects) in &d.kinds {
        let schema = ctx
            .contract
            .schema(kind.schema)
            .cloned()
            .unwrap_or(Value::Null);
        let have = existing.get(kind.name).cloned().unwrap_or_default();
        let duplicated: BTreeSet<&str> = snapshots
            .get(kind.name)
            .map(|s| s.duplicates.iter().map(|(k, _)| k.as_str()).collect())
            .unwrap_or_default();
        for o in objects {
            if kind.is_campaign() {
                let templates = snapshots.get(kind.name).cloned().unwrap_or_default();
                match plan_campaign(o, &templates, &in_use) {
                    Ok(Some(step)) => steps.push(step),
                    Ok(None) => {}
                    Err(p) => problems.push(p),
                }
                continue;
            }
            if duplicated.contains(o.key.as_str()) {
                problems.push(format!(
                    "{} {}: several objects of the API have this {}; rename or retire the extra \
                     ones first",
                    kind.singular, o.key, kind.key
                ));
                continue;
            }
            let mut gates: Vec<Gate> = Vec::new();
            let mut promote: Vec<Step> = Vec::new();
            let current_lifecycle: String;
            match have.get(&o.key) {
                None => {
                    let mut body = o.spec.clone();
                    let mut staged = Vec::new();
                    if kind.is_honeytoken() {
                        // A token that should be retired and does not exist needs nothing.
                        if body
                            .remove("state")
                            .and_then(|s| s.as_str().map(str::to_owned))
                            == Some("retired".to_owned())
                        {
                            continue;
                        }
                    }
                    if kind.is_profile()
                        && o.spec.get("channel").and_then(Value::as_str) == Some(WITHDRAWN)
                    {
                        // The API registers only `development` versions: a withdrawn one that
                        // does not exist has nothing to withdraw.
                        notes.push(format!(
                            "profile version {} is declared withdrawn and does not exist: \
                             nothing to register",
                            o.key
                        ));
                        continue;
                    }
                    if kind.is_profile()
                        && let Some(to) = o.spec.get("channel").and_then(Value::as_str)
                        && to != CHANNELS[0]
                    {
                        body.insert("channel".into(), json!(CHANNELS[0]));
                        staged.push(format!("channel {}", CHANNELS[0]));
                        match promotions(&o.key, CHANNELS[0], to) {
                            Ok(p) => promote = p,
                            Err(e) => problems.push(e),
                        }
                    }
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
                    let mut extra_changes: Vec<FieldChange> = Vec::new();
                    // A token being retired need not match what it was created with.
                    let retiring = kind.is_honeytoken()
                        && o.spec.get("state").and_then(Value::as_str) == Some("retired");
                    if kind.is_honeytoken() {
                        // Fixed at creation (placements are not served by the list).
                        skip.extend(["placements", "kind", "descriptor", "expires_at"]);
                        for field in ["kind", "descriptor", "expires_at"] {
                            let prop = v.property(&schema, field);
                            if !retiring
                                && let Some(want) = o.spec.get(field)
                                && !same(
                                    &v,
                                    prop,
                                    want,
                                    cur.spec.get(field).unwrap_or(&Value::Null),
                                    0,
                                )
                            {
                                problems.push(format!(
                                    "honeytoken {}: `{field}` is fixed at creation; retire the \
                                     token and declare a new one",
                                    o.key
                                ));
                            }
                        }
                        if !retiring && let Some(want) = o.spec.get("placements") {
                            let want = placement_pairs(want);
                            let have = planted_placements(ctx, &cur.id).await?;
                            if want != have {
                                problems.push(format!(
                                    "honeytoken {}: `placements` are fixed at creation (planted: \
                                     {}; declared: {}); retire the token and declare a new one",
                                    o.key,
                                    show_placements(&have),
                                    show_placements(&want)
                                ));
                            }
                        }
                    }
                    if kind.is_profile()
                        && let Some(want) = o.spec.get("bundle_sha256").and_then(Value::as_str)
                        && let Some(have) = cur.spec.get("bundle_sha256").and_then(Value::as_str)
                        && want != have
                    {
                        problems.push(format!(
                            "profile version {}: `bundle_sha256` of a registered version cannot \
                             change; register a new version",
                            o.key
                        ));
                    }
                    if kind.is_profile() {
                        skip.push("channel");
                        let from = cur
                            .spec
                            .get("channel")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        match o.spec.get("channel").and_then(Value::as_str) {
                            Some(to) if to == from => {}
                            Some(to) if to == WITHDRAWN => extra_changes.push(FieldChange {
                                field: "channel".to_owned(),
                                from: cur.spec.get("channel").cloned(),
                                to: json!(WITHDRAWN),
                            }),
                            Some(to) => match promotions(&o.key, from, to) {
                                Ok(p) => promote = p,
                                Err(e) => problems.push(e),
                            },
                            None => {}
                        }
                    }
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
                    // What the definition means, and what of it this key can compare.
                    let mut declared = o.spec.clone();
                    let mut actual = cur.spec.clone();
                    let mut compared = declared.clone();
                    if kind.is_persona() {
                        accounts::keep_undeclared(&mut declared, &actual);
                        compared = declared.clone();
                        hidden_passwords = hidden_passwords
                            .saturating_add(accounts::hide_redacted(&mut compared, &mut actual));
                    }
                    let mut changes = changed_fields(&v, &schema, &compared, &actual, &skip);
                    changes.extend(extra_changes);
                    if !changes.is_empty() {
                        let body = if kind.is_honeytoken() {
                            // `updateHoneytoken` is a patch of the changed members.
                            changes
                                .iter()
                                .map(|c| (c.field.clone(), c.to.clone()))
                                .collect::<Map<String, Value>>()
                        } else {
                            let mut body = cur.spec.clone();
                            for (k, val) in &declared {
                                if !skip.contains(&k.as_str()) {
                                    body.insert(k.clone(), val.clone());
                                }
                            }
                            for c in &changes {
                                if c.field == "channel" {
                                    body.insert("channel".into(), c.to.clone());
                                }
                            }
                            body
                        };
                        if kind.is_persona() && accounts::has_redacted(&body) {
                            problems.push(format!(
                                "persona {}: it differs, but the API hides its honey passwords \
                                 from this key, and a replacement would overwrite them; use a \
                                 key with `deception.manage`",
                                o.key
                            ));
                        } else if kind.replace.is_some() {
                            steps.push(Step::Replace {
                                kind,
                                key: o.key.clone(),
                                id: cur.id.clone(),
                                etag: cur.etag.clone(),
                                body: Value::Object(body),
                                changes,
                            });
                        } else {
                            problems.push(format!(
                                "{} {}: the API cannot change it once created",
                                kind.singular, o.key
                            ));
                        }
                    }
                    current_lifecycle = cur
                        .spec
                        .get("lifecycle")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                }
            }
            steps.append(&mut promote);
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
    if hidden_passwords > 0 {
        notes.push(format!(
            "{hidden_passwords} honey password(s) are hidden from this key (it lacks \
             `deception.manage`) and were not compared"
        ));
    }
    steps.extend(gate_steps);
    steps.extend(lifecycle_steps);
    if prune {
        for kind in KINDS.iter().rev() {
            // Campaigns are not listed by the API: their decoys are pruned as decoys.
            if kind.is_campaign() {
                continue;
            }
            let Some(objects) = d.objects(kind) else {
                continue;
            };
            let declared: BTreeSet<&str> = objects.iter().map(|o| o.key.as_str()).collect();
            let Some(snapshot) = snapshots.get(kind.name) else {
                continue;
            };
            let mut extra: Vec<(&String, &Existing)> = snapshot
                .by_key
                .iter()
                .chain(snapshot.duplicates.iter().map(|(k, e)| (k, e)))
                .filter(|(k, _)| !declared.contains(k.as_str()))
                .collect();
            extra.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.id.cmp(&b.1.id)));
            for (key, cur) in extra {
                if kind.is_honeytoken() {
                    // Tokens are retired, never deleted: late trips stay attributable.
                    let state = cur.spec.get("state").and_then(Value::as_str);
                    if state != Some("retired") {
                        steps.push(Step::Replace {
                            kind,
                            key: key.clone(),
                            id: cur.id.clone(),
                            etag: cur.etag.clone(),
                            body: json!({"state": "retired"}),
                            changes: vec![FieldChange {
                                field: "state".to_owned(),
                                from: cur.spec.get("state").cloned(),
                                to: json!("retired"),
                            }],
                        });
                    }
                    continue;
                }
                if kind.delete.is_none() {
                    steps.push(Step::Keep {
                        kind,
                        key: key.clone(),
                        reason: "the API cannot delete it",
                    });
                    continue;
                }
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
                    id: cur.id.clone(),
                    etag: cur.etag.clone(),
                    retire_from,
                });
            }
        }
    }
    Ok(Plan { steps, notes })
}

/// `(decoy, location)` of each placement, sorted (order and ties are not meaningful).
fn placement_pairs(v: &Value) -> Vec<(Option<String>, String)> {
    let mut out: Vec<(Option<String>, String)> = v
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|p| {
            (
                p.get("decoy_id").and_then(Value::as_str).map(str::to_owned),
                p.get("location")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
            )
        })
        .collect();
    out.sort();
    out
}

/// The placements given when the token was created (`planted`); those the platform recorded
/// later, for values it handed to sessions, are not declared.
async fn planted_placements(
    ctx: &mut Ctx<'_>,
    id: &str,
) -> Result<Vec<(Option<String>, String)>, CliError> {
    let op = ctx.op("getHoneytoken")?;
    let resp = send(ctx, &Call::new(op).path("id", id)).await?;
    let v = resp.json()?;
    let Some(list) = v.get("placements").and_then(Value::as_array) else {
        return Err(CliError::Network(
            "getHoneytoken returned no `placements`".to_owned(),
        ));
    };
    let planted: Vec<Value> = list
        .iter()
        .filter(|p| p.get("method").and_then(Value::as_str) == Some("planted"))
        .cloned()
        .collect();
    Ok(placement_pairs(&Value::Array(planted)))
}

/// A short, safe listing of placements for a message.
fn show_placements(list: &[(Option<String>, String)]) -> String {
    if list.is_empty() {
        return "none".to_owned();
    }
    let mut shown: Vec<String> = list
        .iter()
        .take(4)
        .map(|(decoy, location)| match decoy {
            Some(d) => format!(
                "{} on {}",
                sanitize_clip(location, 60),
                sanitize_clip(d, 40)
            ),
            None => sanitize_clip(location, 60),
        })
        .collect();
    if list.len() > shown.len() {
        shown.push(format!("{} more", list.len() - shown.len()));
    }
    shown.join(", ")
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
    let kept: Vec<String> = plan.kept().map(Step::line).collect();
    if !kept.is_empty() {
        ctx.out.line("Not declared, kept:")?;
        for l in &kept {
            ctx.out.line(&sanitize(&format!("  {l}")))?;
        }
    }
    for n in &plan.notes {
        ctx.out.line(&sanitize(&format!("note: {n}")))?;
    }
    Ok(())
}

fn etag_of(resp: &Response) -> Option<String> {
    resp.etag().or_else(|| {
        let v: Value = serde_json::from_slice(&resp.body).ok()?;
        v.pointer("/meta/etag")
            .or_else(|| v.pointer("/decoy/meta/etag"))
            .or_else(|| v.pointer("/version/meta/etag"))
            .or_else(|| v.get("etag"))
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
    /// Decoy concerned (decoy changes and campaign approvals).
    #[serde(skip_serializing_if = "String::is_empty")]
    decoy: String,
    /// Profile version concerned (promotions).
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_version: Option<String>,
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
    let unexplained_campaign = plan.changes().any(|s| {
        matches!(s, Step::Apply { body, .. } if body.get("reason").and_then(Value::as_str).is_none_or(|r| r.trim().is_empty()))
    });
    if unexplained_campaign && reason.is_none_or(|r| r.trim().is_empty()) {
        return Err(CliError::usage(
            "this plan applies a campaign template that declares no reason: pass --reason \
             (1-1000 characters)",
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
            let what = match &p.profile_version {
                Some(v) => format!("profile version {v}"),
                None => format!("decoy {}", p.decoy),
            };
            ctx.out.note(&format!(
                "  {what}: {} {} ({})",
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
            if kind.is_honeytoken() && !ctx.out.is_json() {
                // The response carries the minted value once: it is dropped, never printed.
                ctx.out.note(&format!(
                    "honeytoken {} minted; its value is not shown (`rsh api \
                     revealHoneytokenValue` reveals it, audited)",
                    sanitize(key)
                ));
            }
            Ok(true)
        }
        Step::Replace {
            kind,
            key,
            id,
            etag,
            body,
            ..
        } => {
            let op_id = kind.replace.ok_or_else(|| {
                CliError::local(format!("{} objects cannot be changed", kind.singular))
            })?;
            let op = ctx.op(op_id)?;
            let tag = need_etag(etag.as_ref(), kind, key)?;
            let resp = send(
                ctx,
                &Call::new(op).path("id", id).if_match(Some(&tag)).json(body),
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
                                profile_version: None,
                                decoy: g.key.clone(),
                                approval_kind: g.kind.to_owned(),
                                approval_id: id,
                                status: "pending: filed now".to_owned(),
                            });
                            Ok(true)
                        }
                        Err(CliError::Api(p)) if p.code == "human_required" => {
                            pending.push(Pending {
                            profile_version: None,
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
                    profile_version: None,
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
                        profile_version: None,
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
        Step::Promote { key, to, .. } => {
            let profiles = KINDS
                .iter()
                .find(|k| k.is_profile())
                .ok_or_else(|| CliError::local("no profile kind"))?;
            let tag = match etags.get(&(profiles.name.to_owned(), key.clone())) {
                Some(t) => t.clone(),
                None => {
                    crate::commands::fetch_etag(ctx, "getProfileVersion", &[("id", key)]).await?
                }
            };
            let op = ctx.op("promoteProfileVersion")?;
            let resp = send(
                ctx,
                &Call::new(op)
                    .path("id", key)
                    .if_match(Some(&tag))
                    .json(&json!({"channel": to})),
            )
            .await?;
            if let Some(t) = etag_of(&resp) {
                etags.insert((profiles.name.to_owned(), key.clone()), t);
            }
            let outcome = resp.json().unwrap_or(Value::Null);
            if outcome.get("status").and_then(Value::as_str) == Some("pending_approval") {
                pending.push(Pending {
                    decoy: String::new(),
                    profile_version: Some(key.clone()),
                    approval_kind: "gate_override".to_owned(),
                    approval_id: outcome
                        .pointer("/gate_override/id")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    status: "pending: a second person completes the gate override".to_owned(),
                });
            }
            Ok(true)
        }
        Step::Apply { template, body, .. } => {
            let mut body = body.clone();
            if let Some(o) = body.as_object_mut()
                && o.get("reason")
                    .and_then(Value::as_str)
                    .is_none_or(|r| r.trim().is_empty())
            {
                o.insert("reason".into(), json!(reason));
            }
            let op = ctx.op("applyCampaignTemplate")?;
            let resp = send(ctx, &Call::new(op).path("id", template).json(&body)).await?;
            let applied = resp.json().unwrap_or(Value::Null);
            for hint in applied
                .get("approvals_needed")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .take(1000)
            {
                let decoy = hint.get("decoy").and_then(Value::as_str).unwrap_or("");
                let kind = hint.get("kind").and_then(Value::as_str).unwrap_or("");
                pending.push(Pending {
                    decoy: sanitize_clip(decoy, 64),
                    profile_version: None,
                    approval_kind: sanitize_clip(kind, 64),
                    approval_id: None,
                    status: "not filed: declare the decoy's exposure under `decoys`, or file it \
                             with `rsh approvals request`"
                        .to_owned(),
                });
            }
            Ok(true)
        }
        Step::Keep { .. } => Ok(false),
        Step::Delete {
            kind,
            key,
            id,
            etag,
            retire_from,
        } => {
            let mut tag = need_etag(etag.as_ref(), kind, key)?;
            if retire_from.is_some() {
                let op = ctx.op("setDecoyLifecycle")?;
                let resp = send(
                    ctx,
                    &Call::new(op)
                        .path("id", id)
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
            let op_id = kind.delete.ok_or_else(|| {
                CliError::local(format!("{} objects cannot be deleted", kind.singular))
            })?;
            let op = ctx.op(op_id)?;
            send(ctx, &Call::new(op).path("id", id).if_match(Some(&tag))).await?;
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
