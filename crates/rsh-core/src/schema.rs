//! JSON Schema of the event model, generated from the types.
//!
//! The checked-in copy lives at `schemas/event.schema.json` at the repository root. A test fails
//! when it is stale; regenerate it with
//! `RSH_UPDATE_SCHEMAS=1 cargo test --test schema_fresh` from `crates/rsh-core`.

use schemars::generate::SchemaSettings;
use serde_json::{Map, Value};

use crate::event::Event;

/// `$id` of the event schema.
pub const EVENT_SCHEMA_ID: &str = "urn:rshoney:schema:event:v1";

/// The JSON Schema (draft 2020-12) of [`Event`], with object keys sorted.
pub fn event_schema() -> Value {
    let generator = SchemaSettings::draft2020_12().into_generator();
    let schema = generator.into_root_schema_for::<Event>();
    let mut value = schema.to_value();
    if let Value::Object(map) = &mut value {
        map.insert("$id".to_owned(), Value::String(EVENT_SCHEMA_ID.to_owned()));
    }
    sort_keys(value)
}

/// The schema as pretty-printed JSON text with a trailing newline.
pub fn event_schema_text() -> String {
    let mut text = serde_json::to_string_pretty(&event_schema()).unwrap_or_default();
    text.push('\n');
    text
}

/// Recursively rebuilds objects with keys in sorted order (stable output whatever the
/// `serde_json` map implementation).
fn sort_keys(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = Map::new();
            for (k, v) in entries {
                out.insert(k, sort_keys(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sort_keys).collect()),
        other => other,
    }
}

/// Every dotted path the schema describes, objects included (`source`, `source.ip`, `rshoney.decoy.id`,
/// `dns.answers.ttl`…), following `$ref`, `anyOf`, `oneOf`, `allOf` and array `items`.
pub fn field_paths(schema: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect(schema, schema, "", &mut out, 0);
    out.sort();
    out.dedup();
    out
}

fn resolve<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    match node.get("$ref").and_then(Value::as_str) {
        Some(r) => r
            .strip_prefix('#')
            .and_then(|pointer| root.pointer(pointer))
            .unwrap_or(node),
        None => node,
    }
}

fn collect(root: &Value, node: &Value, prefix: &str, out: &mut Vec<String>, depth: usize) {
    if depth > 32 {
        return;
    }
    let node = resolve(root, node);
    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(Value::Array(variants)) = node.get(key) {
            for v in variants {
                collect(root, v, prefix, out, depth + 1);
            }
        }
    }
    if let Some(items) = node.get("items") {
        collect(root, items, prefix, out, depth + 1);
    }
    if let Some(Value::Object(props)) = node.get("properties") {
        for (name, sub) in props {
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            out.push(path.clone());
            collect(root, sub, &path, out, depth + 1);
        }
    }
}
