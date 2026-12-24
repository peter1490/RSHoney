//! The rule engine's input: JSON documents built from what the pipeline knows about an item.
//!
//! Four document shapes are evaluated (README, "Mapping"):
//!
//! * **the event** (`rsh_core::Event` as JSON) with the pipeline's conclusions added under
//!   `rshoney.source`, `rshoney.pipeline` and `rshoney.credential.*`;
//! * **events made by the pipeline** for the item (`DerivedRecord::Event`: honeytoken trip
//!   events from enrich), with the same `rshoney.pipeline` block;
//! * **session records** (`dataset: pipeline.session`) for the configured phases;
//! * **findings** and **links** of other stages (`pipeline.finding`, `pipeline.link`).
//!
//! The view is built for evaluation only: it is never stored. Fields the pipeline derives are
//! always rebuilt from annotations (whatever the producer put there is removed first), the
//! secret of a credential attempt is removed, and C0 control characters in every string are
//! replaced by U+FFFD so that no value can contain the separators the engine uses when it
//! joins key parts.

use rsh_core::Event;
use serde_json::{Map, Value, json};

use crate::annotations::Annotations;
use crate::item::WorkItem;
use crate::records::{DerivedRecord, FindingRecord, LinkRecord, SessionRecord};

/// Dataset of session-record documents.
pub(super) const DS_SESSION: &str = "pipeline.session";
/// Dataset of finding documents.
pub(super) const DS_FINDING: &str = "pipeline.finding";
/// Dataset of link documents.
pub(super) const DS_LINK: &str = "pipeline.link";

/// Most findings and token trips listed in an event's `rshoney.pipeline` block.
const MAX_LISTED: usize = 32;

/// rsh-credintel's directory class for a name that matched nothing.
const NO_DIRECTORY_MATCH: &str = "no_match";

/// Replaces C0 control characters (except tab, line feed and carriage return) and DEL in
/// every string of `v`, iteratively (no recursion on attacker-shaped nesting).
pub(super) fn sanitize_strings(v: &mut Value) {
    let mut stack: Vec<&mut Value> = vec![v];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::String(s) => {
                if s.chars().any(is_unsafe_control) {
                    *s = s
                        .chars()
                        .map(|c| if is_unsafe_control(c) { '\u{fffd}' } else { c })
                        .collect();
                }
            }
            Value::Array(a) => stack.extend(a.iter_mut()),
            Value::Object(m) => stack.extend(m.values_mut()),
            _ => {}
        }
    }
}

fn is_unsafe_control(c: char) -> bool {
    (c < ' ' && !matches!(c, '\t' | '\n' | '\r')) || c == '\u{7f}'
}

fn obj(v: &mut Value) -> Option<&mut Map<String, Value>> {
    v.as_object_mut()
}

/// The `rshoney` object of a document, created when missing.
fn rshoney(doc: &mut Value) -> Option<&mut Map<String, Value>> {
    let o = obj(doc)?;
    let r = o
        .entry("rshoney")
        .or_insert_with(|| Value::Object(Map::new()));
    if !r.is_object() {
        *r = Value::Object(Map::new());
    }
    r.as_object_mut()
}

/// Prefix the enrich stage gives a scanner name that only the client claimed (user agent).
const CLAIM_PREFIX: &str = "ua:";

/// `rshoney.source`: the enrich stage's conclusions about the source address.
///
/// `known_scanner` is true only when the address itself is on a list (research-scanner class,
/// a scanner list or a reverse-DNS match). A scanner name the client merely claimed in its user
/// agent is exposed as `scanner_claim` and never sets `known_scanner`: suppression lists keyed
/// on `known_scanner` must not be reachable by sending a scanner's user agent.
fn source_block(a: &Annotations) -> Value {
    let mut m = Map::new();
    if let Some(s) = &a.source {
        let classes = &s.context.classes;
        m.insert("own_tooling".into(), Value::Bool(classes.own_tooling));
        m.insert(
            "research_scanner".into(),
            Value::Bool(classes.research_scanner),
        );
        let (listed, claimed) = match &s.known_scanner {
            Some(n) => match n.strip_prefix(CLAIM_PREFIX) {
                Some(claim) => (None, Some(claim)),
                None => (Some(n.as_str()), None),
            },
            None => (None, None),
        };
        m.insert(
            "known_scanner".into(),
            Value::Bool(listed.is_some() || classes.research_scanner),
        );
        if let Some(n) = listed {
            m.insert("known_scanner_name".into(), Value::String(n.to_owned()));
        }
        if let Some(c) = claimed {
            m.insert("scanner_claim".into(), Value::String(c.to_owned()));
        }
        if let Some(c) = s.class {
            m.insert(
                "class".into(),
                serde_json::to_value(c).unwrap_or(Value::Null),
            );
        }
        m.insert("collapsed".into(), Value::Bool(s.collapsed));
    }
    Value::Object(m)
}

/// Findings already on the item (other stages), most [`MAX_LISTED`].
fn findings_of(item: &WorkItem) -> Vec<Value> {
    item.derived
        .iter()
        .filter_map(|d| match &d.record {
            DerivedRecord::Finding(f) if f.stage != super::NAME => Some(json!({
                "stage": f.stage,
                "kind": f.kind,
                "severity": f.severity,
            })),
            _ => None,
        })
        .take(MAX_LISTED)
        .collect()
}

/// `rshoney.pipeline`: what earlier stages established about the item.
pub(super) fn pipeline_block(item: &WorkItem) -> Value {
    let a = &item.annotations;
    let mut m = Map::new();
    m.insert("key".into(), Value::String(item.key.clone()));
    let flags: Vec<Value> = a
        .flags
        .iter()
        .map(|f| Value::String(f.code.clone()))
        .collect();
    m.insert("flags".into(), Value::Array(flags));
    if !a.skipped.is_empty() {
        m.insert("skipped".into(), json!(a.skipped));
    }
    let fps: Vec<Value> = a
        .fingerprints
        .iter()
        .take(MAX_LISTED)
        .map(|f| json!({ "kind": f.kind.as_str(), "value": f.value }))
        .collect();
    m.insert("fingerprints".into(), Value::Array(fps));
    let trips: Vec<Value> = a
        .token_trips
        .iter()
        .take(MAX_LISTED)
        .map(|t| {
            let planted = t.planted.as_ref();
            json!({
                "kind": t.kind,
                "class": t.class,
                "role": t.role,
                "method": t.method,
                "field": t.observed.field,
                "key_standing": t.key_standing,
                "honeytoken_id": planted.and_then(|p| p.honeytoken_id.clone()),
                "planted_decoy": planted.and_then(|p| p.decoy_id.clone()),
                "planted_session": planted.and_then(|p| p.session_id.clone()),
                "campaign": planted.and_then(|p| p.campaign.clone()),
            })
        })
        .collect();
    m.insert("token_trip_count".into(), json!(a.token_trips.len()));
    m.insert("token_trips".into(), Value::Array(trips));
    let findings = findings_of(item);
    m.insert("finding_count".into(), json!(findings.len()));
    m.insert("findings".into(), Value::Array(findings));
    if let Some(s) = &a.session {
        m.insert(
            "session".into(),
            json!({
                "id": s.session_id,
                "position": s.position,
                "late": s.late,
                "out_of_order": s.out_of_order,
                "opened": s.opened,
            }),
        );
    }
    if let Some(v) = &a.visit {
        m.insert("visit_id".into(), Value::String(v.visit_id.clone()));
    }
    Value::Object(m)
}

/// Whether a finding of `kind` raised by the credentials stage is on the item.
fn has_credential_finding(item: &WorkItem, kind: &str) -> bool {
    item.derived.iter().any(|d| {
        matches!(&d.record, DerivedRecord::Finding(f) if f.stage == "credentials" && f.kind == kind)
    })
}

/// Rebuilds the pipeline-derived fields of `rshoney.credential` and drops the secret.
fn credential_fields(doc: &mut Value, item: &WorkItem) {
    let Some(r) = rshoney(doc) else {
        return;
    };
    let Some(Value::Object(c)) = r.get_mut("credential") else {
        return;
    };
    // The secret never enters the view, sealed or not.
    c.remove("secret");
    for k in [
        "directory_match",
        "directory_class",
        "honey_used",
        "confirmed_valid",
        "record_id",
    ] {
        c.remove(k);
    }
    if let Some(a) = &item.annotations.credential {
        // rsh-credintel reports `no_match` when the name matched nothing.
        let class_matched = a
            .directory_class
            .as_deref()
            .is_some_and(|c| c != NO_DIRECTORY_MATCH);
        c.insert(
            "directory_match".into(),
            Value::Bool(class_matched || has_credential_finding(item, "directory_match")),
        );
        if let Some(d) = &a.directory_class {
            c.insert("directory_class".into(), Value::String(d.clone()));
        }
        c.insert("honey_used".into(), Value::Bool(a.honey_used));
        c.insert(
            "confirmed_valid".into(),
            Value::Bool(has_credential_finding(item, "valid_credential")),
        );
        c.insert("record_id".into(), Value::String(a.record_id.clone()));
    }
}

/// The document of an event (the item's own, or one the pipeline made for it).
pub(super) fn event_doc(ev: &Event, item: &WorkItem, pipeline: &Value) -> Option<Value> {
    let mut doc = serde_json::to_value(ev).ok()?;
    if !doc.is_object() {
        return None;
    }
    credential_fields(&mut doc, item);
    sanitize_strings(&mut doc);
    let r = rshoney(&mut doc)?;
    // What we run is ours to say: the stage writes it from the exposure documents.
    r.remove("estate");
    r.insert("source".into(), source_block(&item.annotations));
    r.insert("pipeline".into(), pipeline.clone());
    Some(doc)
}

fn base_doc(at: Option<String>, dataset: &str) -> Value {
    let mut m = Map::new();
    if let Some(t) = at {
        m.insert("@timestamp".into(), Value::String(t));
    }
    m.insert(
        "event".into(),
        json!({ "kind": "pipeline", "dataset": dataset }),
    );
    m.insert("rshoney".into(), Value::Object(Map::new()));
    Value::Object(m)
}

fn put(m: &mut Map<String, Value>, k: &str, v: Option<Value>) {
    if let Some(v) = v.filter(|v| !v.is_null()) {
        m.insert(k.into(), v);
    }
}

fn s(v: &Option<String>) -> Option<Value> {
    v.as_ref().map(|x| Value::String(x.clone()))
}

/// The document of a session record.
pub(super) fn session_doc(rec: &SessionRecord, at: String) -> Value {
    let sum = &rec.summary;
    let mut doc = base_doc(Some(at), DS_SESSION);
    if let Some(o) = obj(&mut doc) {
        if let Some(Value::Object(e)) = o.get_mut("event") {
            e.insert("action".into(), Value::String(rec.phase.as_str().into()));
        }
        let mut src = Map::new();
        put(&mut src, "ip", s(&sum.source.ip));
        put(&mut src, "port", sum.source.port.map(|p| json!(p)));
        if sum.source.asn.is_some() || sum.source.as_org.is_some() {
            src.insert(
                "as".into(),
                json!({ "number": sum.source.asn, "organization": { "name": sum.source.as_org } }),
            );
        }
        put(
            &mut src,
            "geo",
            sum.source
                .country
                .as_ref()
                .map(|c| json!({ "country_iso_code": c })),
        );
        put(&mut src, "domain", s(&sum.source.hostname));
        o.insert("source".into(), Value::Object(src));
        o.insert(
            "session".into(),
            serde_json::to_value(sum).unwrap_or(Value::Null),
        );
    }
    if let Some(r) = rshoney(&mut doc) {
        r.insert("session".into(), json!({ "id": sum.session_id }));
        r.insert(
            "decoy".into(),
            serde_json::to_value(&sum.decoy).unwrap_or(Value::Null),
        );
        if let Some(a) = &sum.actor_id {
            r.insert("actor".into(), json!({ "id": a }));
        }
        let mut at = Map::new();
        put(
            &mut at,
            "source_class",
            sum.source_class.and_then(|c| serde_json::to_value(c).ok()),
        );
        put(
            &mut at,
            "stage",
            sum.stage.and_then(|c| serde_json::to_value(c).ok()),
        );
        if !sum.vulns.is_empty() {
            at.insert("vuln".into(), json!(sum.vulns));
        }
        if !sum.techniques.is_empty() {
            at.insert("technique".into(), json!(sum.techniques));
        }
        put(&mut at, "tool", s(&sum.tool));
        r.insert("attribution".into(), Value::Object(at));
    }
    sanitize_strings(&mut doc);
    doc
}

/// The document of a finding raised by another stage.
pub(super) fn finding_doc(f: &FindingRecord, at: String) -> Value {
    let mut doc = base_doc(Some(at), DS_FINDING);
    if let Some(o) = obj(&mut doc) {
        let mut src = Map::new();
        put(&mut src, "ip", s(&f.subject.source_ip));
        o.insert("source".into(), Value::Object(src));
        o.insert(
            "finding".into(),
            json!({
                "stage": f.stage,
                "kind": f.kind,
                "severity": f.severity,
                "summary": f.summary,
                "event_key": f.subject.event_key,
            }),
        );
    }
    if let Some(r) = rshoney(&mut doc) {
        if let Some(sid) = &f.subject.session_id {
            r.insert("session".into(), json!({ "id": sid }));
        }
        if let Some(d) = &f.subject.decoy_id {
            r.insert("decoy".into(), json!({ "id": d }));
        }
    }
    sanitize_strings(&mut doc);
    doc
}

/// The document of a link raised by another stage.
pub(super) fn link_doc(l: &LinkRecord, at: String) -> Value {
    let mut doc = base_doc(Some(at), DS_LINK);
    if let Some(o) = obj(&mut doc) {
        o.insert(
            "link".into(),
            json!({
                "type": l.link_type,
                "from": l.from,
                "to": l.to,
                "strength": if l.strength.is_finite() { l.strength } else { 0.0 },
                "evidence_count": l.evidence.len(),
            }),
        );
    }
    sanitize_strings(&mut doc);
    doc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_replaced_everywhere() {
        let mut v = json!({"a": ["x\u{1f}y", {"b": "ok\tline\n"}], "c": "\u{0}"});
        sanitize_strings(&mut v);
        assert_eq!(v["a"][0], "x\u{fffd}y");
        assert_eq!(v["a"][1]["b"], "ok\tline\n");
        assert_eq!(v["c"], "\u{fffd}");
    }

    #[test]
    fn deep_nesting_does_not_recurse() {
        let mut v = json!("x\u{1}");
        for _ in 0..50_000 {
            v = Value::Array(vec![v]);
        }
        sanitize_strings(&mut v);
        // Unwind without a recursive drop.
        let mut cur = v;
        while let Value::Array(mut a) = cur {
            cur = a.pop().unwrap_or(Value::Null);
        }
        assert_eq!(cur, json!("x\u{fffd}"));
    }
}
