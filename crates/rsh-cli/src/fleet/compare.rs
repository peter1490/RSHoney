//! How a declared value is compared with the API's value.
//!
//! - Objects compare member by member. A member missing on one side matches when the other
//!   side's value is empty (`null`, `false`, `0`, `""`, `[]`, `{}`) or equals the default the
//!   contract declares for it: the API fills defaults and omits empty members, and a definition
//!   need not spell them out.
//! - Arrays compare element by element (order matters: the API stores lists as given).
//! - Numbers compare by value (`1` and `1.0` are equal); strings that both parse as RFC 3339
//!   timestamps compare as instants, and strings that both parse as IP addresses compare as
//!   addresses (the API normalises both).

use std::net::IpAddr;

use serde_json::{Map, Value};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::contract::schema::Validator;

/// Deepest nesting compared.
const MAX_DEPTH: u32 = 64;

/// Whether `v` is an empty value.
pub fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

fn same_string(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(x), Ok(y)) = (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        return x == y;
    }
    if a.len() <= 64
        && b.len() <= 64
        && let (Ok(x), Ok(y)) = (
            OffsetDateTime::parse(a, &Rfc3339),
            OffsetDateTime::parse(b, &Rfc3339),
        )
    {
        return x == y;
    }
    false
}

fn missing_matches(
    v: &Validator<'_>,
    schema: Option<&Value>,
    key: &str,
    present: &Value,
    depth: u32,
) -> bool {
    if is_empty(present) {
        return true;
    }
    let prop = schema
        .and_then(|s| v.object_schema(s))
        .and_then(|o| o.get("properties"))
        .and_then(|p| p.get(key));
    match prop.and_then(|p| p.get("default")) {
        Some(d) => same(v, prop, d, present, depth + 1),
        None => false,
    }
}

/// Whether the declared value `desired` equals the API's value `actual` (see the module
/// documentation). `schema` is the contract schema of the value, when known.
pub fn same(
    v: &Validator<'_>,
    schema: Option<&Value>,
    desired: &Value,
    actual: &Value,
    depth: u32,
) -> bool {
    if depth > MAX_DEPTH {
        return desired == actual;
    }
    match (desired, actual) {
        (Value::Object(d), Value::Object(a)) => {
            for (k, dv) in d {
                let ps = schema.and_then(|s| v.property(s, k));
                match a.get(k) {
                    Some(av) => {
                        if !same(v, ps, dv, av, depth + 1) {
                            return false;
                        }
                    }
                    None => {
                        if !missing_matches(v, schema, k, dv, depth) {
                            return false;
                        }
                    }
                }
            }
            for (k, av) in a {
                if !d.contains_key(k) && !missing_matches(v, schema, k, av, depth) {
                    return false;
                }
            }
            true
        }
        (Value::Array(d), Value::Array(a)) => {
            let is = schema.and_then(|s| v.items(s));
            d.len() == a.len() && d.iter().zip(a).all(|(x, y)| same(v, is, x, y, depth + 1))
        }
        (Value::Number(x), Value::Number(y)) => {
            if let (Some(i), Some(j)) = (x.as_i64(), y.as_i64()) {
                i == j
            } else if let (Some(i), Some(j)) = (x.as_u64(), y.as_u64()) {
                i == j
            } else {
                x.as_f64() == y.as_f64()
            }
        }
        (Value::String(x), Value::String(y)) => same_string(x, y),
        (d, a) => d == a || (is_empty(d) && is_empty(a)),
    }
}

/// A member whose declared value differs from the API's.
#[derive(Clone, Debug, serde::Serialize)]
pub struct FieldChange {
    /// Member name.
    pub field: String,
    /// The API's value (absent when the member is missing).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<Value>,
    /// The declared value.
    pub to: Value,
}

/// The declared members of `desired` (except `skip`) whose value differs from `actual`.
/// Members the definition does not declare are not managed and never differ.
pub fn changed_fields(
    v: &Validator<'_>,
    schema: &Value,
    desired: &Map<String, Value>,
    actual: &Map<String, Value>,
    skip: &[&str],
) -> Vec<FieldChange> {
    let mut out = Vec::new();
    for (k, dv) in desired {
        if skip.contains(&k.as_str()) {
            continue;
        }
        let ps = v.property(schema, k);
        let differs = match actual.get(k) {
            Some(av) => !same(v, ps, dv, av, 0),
            None => !missing_matches(v, Some(schema), k, dv, 0),
        };
        if differs {
            out.push(FieldChange {
                field: k.clone(),
                from: actual.get(k).cloned(),
                to: dv.clone(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn with_validator(f: impl Fn(&Validator<'_>)) {
        let Ok(c) = crate::contract::contract() else {
            return;
        };
        f(&c.validator());
    }

    #[test]
    fn defaults_and_empty_members_match() {
        with_validator(|v| {
            let schema = json!({"$ref": "#/components/schemas/TwinQualificationPolicy"});
            let desired = json!({"enabled": true, "max_concurrent": 2, "max_session_seconds": 600});
            let actual = json!({"enabled": true, "max_concurrent": 2, "max_session_seconds": 600,
                                "pool": null, "min_stage": null, "on_honey_credential": false,
                                "on_watched_actor": false});
            assert!(same(v, Some(&schema), &desired, &actual, 0));
            let differs = json!({"enabled": true, "max_concurrent": 2, "max_session_seconds": 600,
                                 "on_watched_actor": true});
            assert!(!same(v, Some(&schema), &desired, &differs, 0));
        });
    }

    #[test]
    fn normalised_scalars() {
        with_validator(|v| {
            assert!(same(
                v,
                None,
                &json!("2001:db8::1"),
                &json!("2001:DB8:0:0::1"),
                0
            ));
            assert!(same(
                v,
                None,
                &json!("2026-01-01T00:00:00Z"),
                &json!("2026-01-01T00:00:00.000+00:00"),
                0
            ));
            assert!(same(v, None, &json!(1), &json!(1.0), 0));
            assert!(!same(v, None, &json!("a"), &json!("b"), 0));
            assert!(!same(v, None, &json!([1, 2]), &json!([2, 1]), 0));
        });
    }

    #[test]
    fn only_declared_members_are_managed() {
        with_validator(|v| {
            let schema = json!({"$ref": "#/components/schemas/Decoy"});
            let desired = json!({"id": "x", "labels": {"a": "1"}});
            let actual = json!({"id": "x", "labels": {"a": "2"}, "name": "unmanaged"});
            let (Some(d), Some(a)) = (desired.as_object(), actual.as_object()) else {
                return;
            };
            let ch = changed_fields(v, &schema, d, a, &[]);
            assert_eq!(ch.len(), 1);
            assert_eq!(ch.first().map(|c| c.field.as_str()), Some("labels"));
            let desired = json!({"id": "x", "labels": {}});
            let actual = json!({"id": "x"});
            let (Some(d), Some(a)) = (desired.as_object(), actual.as_object()) else {
                return;
            };
            assert!(changed_fields(v, &schema, d, a, &[]).is_empty());
        });
    }
}
