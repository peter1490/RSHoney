//! A stateful fake of the fleet part of the API, enough for `rsh fleet` and the decoy and
//! approval commands. It follows the behaviour documented in the contract and the rsh-api
//! README: views `{id, spec, meta}`, entity tags with `If-Match` (428 without, 412 on mismatch),
//! cursor paging, decoys created as non-internet drafts, two-person changes refused with
//! `approval_required`, lifecycle only through its own operation, server-filled defaults.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};

use crate::server::{Recorded, Reply, Server, json as reply_json, problem};

/// One stored object.
#[derive(Clone, Debug)]
pub struct Obj {
    pub spec: Value,
    pub rev: u64,
}

/// State of the fake.
#[derive(Default)]
pub struct State {
    /// `(collection, id)` → object; collections: sensors, farm-nodes, twin-pools, personas, decoys.
    pub objects: BTreeMap<(String, String), Obj>,
    /// Approval requests as served.
    pub approvals: Vec<Value>,
    /// `createApproval` answers `human_required` (the caller is an API key).
    pub human_required: bool,
    /// Operations forced to answer this status and problem code.
    pub force: BTreeMap<String, (u16, String)>,
    /// Rows per page.
    pub page_size: usize,
}

pub struct Fake {
    pub state: Arc<Mutex<State>>,
    pub server: Server,
}

const INTERNET: [&str; 2] = ["external_unattributed", "external_branded"];

fn etag(coll: &str, id: &str, rev: u64) -> String {
    format!("\"{coll}-{id}-{rev}\"")
}

fn view(coll: &str, id: &str, o: &Obj) -> Value {
    json!({"id": id, "spec": o.spec, "meta": {"revision": o.rev, "etag": etag(coll, id, o.rev),
        "created_at": "2026-01-01T00:00:00Z", "created_by": "usr_test", "updated_at": "2026-01-01T00:00:00Z",
        "updated_by": "usr_test"}})
}

fn with_etag(status: u16, coll: &str, id: &str, o: &Obj) -> Reply {
    Reply::Json(
        status,
        view(coll, id, o),
        vec![("ETag".into(), etag(coll, id, o.rev))],
    )
}

fn default_egress() -> Value {
    json!({"mode": "deny_all", "fetch_proxy": null, "controlled_callback": null})
}

/// Defaults the server fills in (as a real server would normalise a stored object).
fn normalise(coll: &str, spec: &mut Value) {
    let Some(m) = spec.as_object_mut() else {
        return;
    };
    if coll == "decoys" {
        m.entry("egress").or_insert_with(default_egress);
        if m.get("egress") == Some(&Value::Null) {
            m.insert("egress".into(), default_egress());
        }
        m.entry("approvals").or_insert_with(|| json!([]));
        m.entry("labels").or_insert_with(|| json!({}));
        m.entry("name").or_insert(Value::Null);
    }
}

fn collection(op: &str) -> Option<&'static str> {
    let c = if op.ends_with("Sensor") || op.ends_with("Sensors") {
        "sensors"
    } else if op.ends_with("FarmNode") || op.ends_with("FarmNodes") {
        "farm-nodes"
    } else if op.ends_with("TwinPool") || op.ends_with("TwinPools") {
        "twin-pools"
    } else if op.ends_with("Persona") || op.ends_with("Personas") {
        "personas"
    } else if op.ends_with("Decoy") || op.ends_with("Decoys") || op == "setDecoyLifecycle" {
        "decoys"
    } else {
        return None;
    };
    Some(c)
}

fn key_member(coll: &str) -> &'static str {
    match coll {
        "farm-nodes" | "twin-pools" => "name",
        _ => "id",
    }
}

fn last_segment(r: &Recorded, from_end: usize) -> String {
    let segs: Vec<&str> = r.path.split('/').collect();
    segs.len()
        .checked_sub(1 + from_end)
        .and_then(|i| segs.get(i))
        .map(|s| (*s).to_owned())
        .unwrap_or_default()
}

fn page(items: Vec<Value>, r: &Recorded, size: usize) -> Reply {
    let start: usize = r
        .query_value("cursor")
        .and_then(|c| c.strip_prefix("c"))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let size = size.max(1);
    let end = start.saturating_add(size).min(items.len());
    let rows: Vec<Value> = items
        .get(start..end)
        .map(<[Value]>::to_vec)
        .unwrap_or_default();
    let mut body = json!({"items": rows});
    if end < items.len() {
        body["next_cursor"] = json!(format!("c{end}"));
    }
    reply_json(200, body)
}

impl Fake {
    pub fn start() -> Fake {
        let state = Arc::new(Mutex::new(State {
            page_size: 2,
            ..State::default()
        }));
        let s2 = state.clone();
        let server = Server::start(move |r| {
            let mut st = s2.lock().expect("state");
            handle(&mut st, r)
        });
        Fake { state, server }
    }

    pub fn url(&self) -> String {
        self.server.url()
    }

    /// Stores an object directly (as if created earlier).
    pub fn put(&self, coll: &str, spec: Value) {
        let mut spec = spec;
        normalise(coll, &mut spec);
        let id = spec
            .get(key_member(coll))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        self.state
            .lock()
            .expect("state")
            .objects
            .insert((coll.to_owned(), id), Obj { spec, rev: 1 });
    }

    pub fn get(&self, coll: &str, id: &str) -> Option<Obj> {
        self.state
            .lock()
            .expect("state")
            .objects
            .get(&(coll.to_owned(), id.to_owned()))
            .cloned()
    }

    pub fn ids(&self, coll: &str) -> Vec<String> {
        self.state
            .lock()
            .expect("state")
            .objects
            .keys()
            .filter(|(c, _)| c == coll)
            .map(|(_, id)| id.clone())
            .collect()
    }

    pub fn force(&self, op: &str, status: u16, code: &str) {
        self.state
            .lock()
            .expect("state")
            .force
            .insert(op.to_owned(), (status, code.to_owned()));
    }

    pub fn approvals(&self) -> Vec<Value> {
        self.state.lock().expect("state").approvals.clone()
    }

    pub fn set_approval_status(&self, status: &str) {
        for a in &mut self.state.lock().expect("state").approvals {
            a["status"] = json!(status);
            a["effective_status"] = json!(status);
        }
    }
}

fn check_if_match(r: &Recorded, coll: &str, id: &str, o: &Obj) -> Option<Reply> {
    match r.header("if-match") {
        None => Some(problem(428, "precondition_required")),
        Some(t) if t == etag(coll, id, o.rev) || t == "*" => None,
        Some(_) => Some(problem(412, "precondition_failed")),
    }
}

fn changed(a: Option<&Value>, b: Option<&Value>, default: &Value) -> bool {
    let norm = |v: Option<&Value>| match v {
        None | Some(Value::Null) => default.clone(),
        Some(v) => v.clone(),
    };
    norm(a) != norm(b)
}

fn handle(st: &mut State, r: &Recorded) -> Reply {
    let op = r.op().to_owned();
    if let Some((status, code)) = st.force.get(&op) {
        return problem(*status, code);
    }
    if op == "listApprovals" {
        return page(st.approvals.clone(), r, 100);
    }
    if op == "createApproval" {
        if st.human_required {
            return problem(403, "human_required");
        }
        let b = r.json();
        let n = st.approvals.len();
        let id = format!("apv_0{:0>25}", n);
        let a = json!({"id": id, "kind": b["kind"], "object_id": b["object_id"], "object_revision": 1,
            "change": b["change"], "change_digest": "0".repeat(64), "summary": "change", "reason": b["reason"],
            "requested_by": "usr_test", "requested_at": "2026-01-01T00:00:00Z", "expires_at": "2026-01-02T00:00:00Z",
            "status": "pending", "effective_status": "pending", "revision": 1, "etag": format!("\"apv-{n}\"")});
        st.approvals.push(a.clone());
        return reply_json(201, a);
    }
    let Some(coll) = collection(&op) else {
        return problem(404, "not_found");
    };
    let km = key_member(coll);
    if op.starts_with("list") {
        let items: Vec<Value> = st
            .objects
            .iter()
            .filter(|((c, _), _)| c == coll)
            .map(|((_, id), o)| view(coll, id, o))
            .collect();
        return page(items, r, st.page_size);
    }
    if op.starts_with("create") {
        let mut spec = r.json();
        let id = spec
            .get(km)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if st.objects.contains_key(&(coll.to_owned(), id.clone())) {
            return problem(409, "conflict");
        }
        if coll == "decoys" {
            if spec.get("lifecycle").and_then(Value::as_str) != Some("draft") {
                return problem(422, "invalid_state");
            }
            if spec
                .get("exposure")
                .and_then(Value::as_str)
                .is_some_and(|e| INTERNET.contains(&e))
                || changed(spec.get("egress"), None, &default_egress())
                || changed(spec.get("twin_policy"), None, &Value::Null)
            {
                return problem(409, "approval_required");
            }
        }
        normalise(coll, &mut spec);
        let o = Obj { spec, rev: 1 };
        let reply = with_etag(201, coll, &id, &o);
        st.objects.insert((coll.to_owned(), id), o);
        return reply;
    }
    let lifecycle = op == "setDecoyLifecycle";
    let id = if lifecycle {
        last_segment(r, 1)
    } else {
        last_segment(r, 0)
    };
    let key = (coll.to_owned(), id.clone());
    let Some(cur) = st.objects.get(&key).cloned() else {
        return problem(404, "not_found");
    };
    if op.starts_with("get") {
        return with_etag(200, coll, &id, &cur);
    }
    if let Some(p) = check_if_match(r, coll, &id, &cur) {
        return p;
    }
    if lifecycle {
        let to = r.json()["state"].clone();
        let mut spec = cur.spec.clone();
        spec["lifecycle"] = to;
        let o = Obj {
            spec,
            rev: cur.rev + 1,
        };
        let reply = with_etag(200, coll, &id, &o);
        st.objects.insert(key, o);
        return reply;
    }
    if op.starts_with("replace") {
        let mut spec = r.json();
        if coll == "decoys" {
            let old: &Map<String, Value> = match cur.spec.as_object() {
                Some(m) => m,
                None => return problem(500, "internal"),
            };
            if spec.get("lifecycle") != old.get("lifecycle") {
                return problem(422, "invalid_transition");
            }
            let widening = spec.get("exposure") != old.get("exposure")
                && spec
                    .get("exposure")
                    .and_then(Value::as_str)
                    .is_some_and(|e| INTERNET.contains(&e));
            if widening
                || changed(spec.get("egress"), old.get("egress"), &default_egress())
                || changed(
                    spec.get("twin_policy"),
                    old.get("twin_policy"),
                    &Value::Null,
                )
                || changed(spec.get("approvals"), old.get("approvals"), &json!([]))
            {
                return problem(409, "approval_required");
            }
        }
        normalise(coll, &mut spec);
        let o = Obj {
            spec,
            rev: cur.rev + 1,
        };
        let reply = with_etag(200, coll, &id, &o);
        st.objects.insert(key, o);
        return reply;
    }
    if op.starts_with("delete") {
        if coll == "decoys" {
            let l = cur
                .spec
                .get("lifecycle")
                .and_then(Value::as_str)
                .unwrap_or("");
            if l != "draft" && l != "retired" {
                return problem(409, "conflict");
            }
        }
        st.objects.remove(&key);
        return Reply::Bytes(204, String::new(), Vec::new(), Vec::new());
    }
    problem(404, "not_found")
}
