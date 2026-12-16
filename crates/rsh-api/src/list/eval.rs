//! In-memory evaluation of filters, sorting and keyset pagination over JSON rows.
//!
//! Used by the in-memory ports. Production stores translate [`Filter`] into their own query
//! language with bound parameters and implement the same ordering: sort keys in order, missing
//! values last, then the row identifier.

use std::cmp::Ordering;
use std::net::IpAddr;

use serde_json::Value;

use crate::list::fields::{FieldDef, FieldSet, FieldType};
use crate::list::filter::{Filter, Predicate, parse_date};
use crate::list::{CursorPos, ListQuery, SortSpec};

/// Values at a JSON pointer where `*` iterates array elements (and object values); a leaf
/// array yields its elements.
pub fn values_at<'a>(row: &'a Value, pointer: &str) -> Vec<&'a Value> {
    let mut current: Vec<&Value> = vec![row];
    for seg in pointer.split('/').skip(1) {
        let mut next = Vec::new();
        for v in current {
            if seg == "*" {
                match v {
                    Value::Array(items) => next.extend(items.iter()),
                    Value::Object(map) => next.extend(map.values()),
                    _ => {}
                }
            } else {
                let key = seg.replace("~1", "/").replace("~0", "~");
                match v {
                    Value::Object(map) => {
                        if let Some(x) = map.get(&key) {
                            next.push(x);
                        }
                    }
                    Value::Array(items) => {
                        if let Ok(i) = key.parse::<usize>()
                            && let Some(x) = items.get(i)
                        {
                            next.push(x);
                        }
                    }
                    _ => {}
                }
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    let mut out = Vec::new();
    for v in current {
        match v {
            Value::Array(items) => out.extend(items.iter()),
            Value::Null => {}
            other => out.push(other),
        }
    }
    out
}

/// Text form of a scalar.
pub fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn in_cidr(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX
                .checked_shl(32u32.saturating_sub(u32::from(len)))
                .unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX
                .checked_shl(128u32.saturating_sub(u32::from(len)))
                .unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn predicate_matches(p: &Predicate, v: &Value) -> bool {
    match p {
        Predicate::Exists => scalar_text(v).is_some_and(|s| !s.is_empty()),
        Predicate::Equals(want) => scalar_text(v).is_some_and(|s| s.to_lowercase() == *want),
        Predicate::Contains(want) => {
            scalar_text(v).is_some_and(|s| s.to_lowercase().contains(want))
        }
        Predicate::Glob(g) => scalar_text(v).is_some_and(|s| g.matches(&s)),
        Predicate::Ip(want) => v
            .as_str()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip == *want),
        Predicate::Cidr(net, len) => v
            .as_str()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .is_some_and(|ip| in_cidr(ip, *net, *len)),
        Predicate::Number(cmp, want) => as_f64(v)
            .and_then(|x| x.partial_cmp(want))
            .is_some_and(|o| cmp.holds(o)),
        Predicate::Date(cmp, want) => v
            .as_str()
            .and_then(parse_date)
            .is_some_and(|t| cmp.holds(t.cmp(want))),
        Predicate::Bool(want) => v.as_bool() == Some(*want),
    }
}

/// Whether `row` matches `filter`.
pub fn matches(filter: &Filter, set: &FieldSet, row: &Value) -> bool {
    match filter {
        Filter::And(children) => children.iter().all(|c| matches(c, set, row)),
        Filter::Or(children) => children.iter().any(|c| matches(c, set, row)),
        Filter::Not(child) => !matches(child, set, row),
        Filter::Term(t) => {
            let pointers: Vec<&str> = match t.field {
                Some(i) => set
                    .at(i)
                    .map(|f| vec![f.pointer.as_str()])
                    .unwrap_or_default(),
                None => set.free_text.iter().map(String::as_str).collect(),
            };
            pointers
                .iter()
                .flat_map(|p| values_at(row, p))
                .any(|v| predicate_matches(&t.predicate, v))
        }
    }
}

/// A comparable sort value.
#[derive(Clone, Debug, PartialEq)]
pub enum SortValue {
    /// No value (sorts last in both directions).
    Missing,
    /// Boolean.
    Bool(bool),
    /// Number.
    Num(f64),
    /// IP address.
    Ip(IpAddr),
    /// Date (nanoseconds).
    Date(i128),
    /// Text (compared case-insensitively, then exactly).
    Text(String),
}

impl SortValue {
    /// Extracts the sort value of `field` from a row.
    pub fn of(row: &Value, pointer: &str, ty: FieldType) -> Self {
        let Some(v) = values_at(row, pointer).into_iter().next() else {
            return SortValue::Missing;
        };
        Self::from_json(v, ty)
    }

    /// The sort value of `field` in a row: enumerations sort in their declared order (for
    /// severities, `informational < low < … < critical`), not alphabetically.
    pub fn of_field(row: &Value, field: &FieldDef) -> Self {
        let Some(v) = values_at(row, &field.pointer).into_iter().next() else {
            return SortValue::Missing;
        };
        Self::from_json_field(v, field)
    }

    /// Interprets a JSON scalar (from a row or a cursor) as a value of `field`.
    pub fn from_json_field(v: &Value, field: &FieldDef) -> Self {
        let Some(values) = &field.values else {
            return Self::from_json(v, field.ty);
        };
        match v {
            // A cursor holds the position.
            Value::Number(n) => n.as_f64().map(SortValue::Num).unwrap_or(SortValue::Missing),
            Value::String(s) => {
                let pos = values
                    .iter()
                    .position(|x| x.eq_ignore_ascii_case(s))
                    .unwrap_or(values.len());
                SortValue::Num(f64::from(u32::try_from(pos).unwrap_or(u32::MAX)))
            }
            _ => SortValue::Missing,
        }
    }

    /// Interprets a JSON scalar (from a row or a cursor) as `ty`.
    pub fn from_json(v: &Value, ty: FieldType) -> Self {
        match ty {
            FieldType::Number => as_f64(v).map(SortValue::Num).unwrap_or(SortValue::Missing),
            FieldType::Boolean => v
                .as_bool()
                .map(SortValue::Bool)
                .unwrap_or(SortValue::Missing),
            FieldType::Ip => v
                .as_str()
                .and_then(|s| s.parse().ok())
                .map(SortValue::Ip)
                .unwrap_or(SortValue::Missing),
            FieldType::Date => v
                .as_str()
                .and_then(parse_date)
                .map(|t| SortValue::Date(t.unix_nanos()))
                .unwrap_or(SortValue::Missing),
            FieldType::Keyword | FieldType::Text => scalar_text(v)
                .map(SortValue::Text)
                .unwrap_or(SortValue::Missing),
        }
    }

    /// JSON form, for cursors.
    pub fn to_json(&self) -> Value {
        match self {
            SortValue::Missing => Value::Null,
            SortValue::Bool(b) => Value::Bool(*b),
            SortValue::Num(n) => serde_json::Number::from_f64(*n)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            SortValue::Ip(ip) => Value::String(ip.to_string()),
            SortValue::Date(n) => rsh_core::Timestamp::from_unix_nanos(*n)
                .map(|t| Value::String(t.to_string()))
                .unwrap_or(Value::Null),
            SortValue::Text(s) => Value::String(s.clone()),
        }
    }

    fn cmp_present(&self, other: &Self) -> Ordering {
        use SortValue::*;
        match (self, other) {
            (Bool(a), Bool(b)) => a.cmp(b),
            (Num(a), Num(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
            (Ip(a), Ip(b)) => a.cmp(b),
            (Date(a), Date(b)) => a.cmp(b),
            (Text(a), Text(b)) => a
                .to_lowercase()
                .cmp(&b.to_lowercase())
                .then_with(|| a.cmp(b)),
            _ => Ordering::Equal,
        }
    }

    /// Order under a direction, missing values last.
    pub fn cmp_dir(&self, other: &Self, descending: bool) -> Ordering {
        match (self, other) {
            (SortValue::Missing, SortValue::Missing) => Ordering::Equal,
            (SortValue::Missing, _) => Ordering::Greater,
            (_, SortValue::Missing) => Ordering::Less,
            (a, b) => {
                let o = a.cmp_present(b);
                if descending { o.reverse() } else { o }
            }
        }
    }
}

/// Sort key of a row: values of the sort fields, then the identifier.
pub fn sort_key(
    row: &Value,
    set: &FieldSet,
    sort: &SortSpec,
    id: &str,
) -> (Vec<SortValue>, String) {
    let values = sort
        .keys
        .iter()
        .map(|k| match set.at(k.field) {
            Some(f) => SortValue::of_field(row, f),
            None => SortValue::Missing,
        })
        .collect();
    (values, id.to_owned())
}

/// Compares two sort keys under `sort` (identifier ties broken in the last key's direction).
pub fn compare_keys(
    a: &(Vec<SortValue>, String),
    b: &(Vec<SortValue>, String),
    sort: &SortSpec,
) -> Ordering {
    for (i, k) in sort.keys.iter().enumerate() {
        let (Some(x), Some(y)) = (a.0.get(i), b.0.get(i)) else {
            continue;
        };
        let o = x.cmp_dir(y, k.descending);
        if o != Ordering::Equal {
            return o;
        }
    }
    let desc = sort.keys.last().is_some_and(|k| k.descending);
    let o = a.1.cmp(&b.1);
    if desc { o.reverse() } else { o }
}

/// Converts a cursor position into a comparable key.
pub fn cursor_key(pos: &CursorPos, set: &FieldSet, sort: &SortSpec) -> (Vec<SortValue>, String) {
    let values = sort
        .keys
        .iter()
        .enumerate()
        .map(|(i, k)| match (set.at(k.field), pos.keys.get(i)) {
            (Some(f), Some(v)) if !v.is_null() => SortValue::from_json_field(v, f),
            _ => SortValue::Missing,
        })
        .collect();
    (values, pos.id.clone())
}

/// The outcome of [`select`].
pub struct Selection {
    /// Identifiers of the page's rows, in order.
    pub ids: Vec<String>,
    /// Position after the last row, when more rows follow.
    pub next: Option<CursorPos>,
    /// Rows matching the filter (all pages).
    pub total: u64,
}

/// Filters, sorts and pages `rows` (`(id, json)`), following `query`.
pub fn select<'a>(
    rows: impl Iterator<Item = (&'a str, &'a Value)>,
    query: &ListQuery,
) -> Selection {
    let set = query.fields;
    let mut matching: Vec<((Vec<SortValue>, String), &str)> = rows
        .filter(|(_, row)| query.filter.as_ref().is_none_or(|f| matches(f, set, row)))
        .map(|(id, row)| (sort_key(row, set, &query.sort, id), id))
        .collect();
    let total = u64::try_from(matching.len()).unwrap_or(u64::MAX);
    matching.sort_by(|a, b| compare_keys(&a.0, &b.0, &query.sort));
    let after = query
        .after
        .as_ref()
        .map(|p| cursor_key(p, set, &query.sort));
    let mut page: Vec<&((Vec<SortValue>, String), &str)> = matching
        .iter()
        .filter(|(k, _)| {
            after
                .as_ref()
                .is_none_or(|a| compare_keys(k, a, &query.sort) == Ordering::Greater)
        })
        .take(query.limit.saturating_add(1))
        .collect();
    let more = page.len() > query.limit;
    page.truncate(query.limit);
    let next = if more {
        page.last().map(|(k, _)| CursorPos {
            keys: k.0.iter().map(SortValue::to_json).collect(),
            id: k.1.clone(),
        })
    } else {
        None
    };
    Selection {
        ids: page.iter().map(|(_, id)| (*id).to_owned()).collect(),
        next,
        total,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pointer_wildcards() {
        let row = json!({"a": [{"b": 1}, {"b": [2, 3]}], "c": null});
        let v: Vec<String> = values_at(&row, "/a/*/b")
            .iter()
            .filter_map(|v| scalar_text(v))
            .collect();
        assert_eq!(v, ["1", "2", "3"]);
        assert!(values_at(&row, "/c").is_empty());
        assert!(values_at(&row, "/nope/x").is_empty());
    }

    #[test]
    fn cidr() {
        assert!(in_cidr(
            "10.1.2.3".parse().unwrap(),
            "10.0.0.0".parse().unwrap(),
            8
        ));
        assert!(!in_cidr(
            "11.1.2.3".parse().unwrap(),
            "10.0.0.0".parse().unwrap(),
            8
        ));
        assert!(in_cidr(
            "1.2.3.4".parse().unwrap(),
            "0.0.0.0".parse().unwrap(),
            0
        ));
        assert!(in_cidr(
            "2001:db8::1".parse().unwrap(),
            "2001:db8::".parse().unwrap(),
            32
        ));
    }

    #[test]
    fn enumerations_sort_in_declared_order() {
        let set = FieldSet::builder("/id")
            .keyword("id", "/id", "Id.")
            .enumeration(
                "severity",
                "/severity",
                "Severity.",
                ["informational", "low", "medium", "high", "critical"],
            )
            .sortable()
            .build();
        let sort = SortSpec::parse("-severity", &set).unwrap();
        let rows: Vec<(String, Value)> = ["low", "critical", "informational", "high", "medium"]
            .iter()
            .enumerate()
            .map(|(i, s)| {
                (
                    format!("r{i}"),
                    json!({"id": format!("r{i}"), "severity": s}),
                )
            })
            .collect();
        let mut keyed: Vec<_> = rows
            .iter()
            .map(|(id, row)| (sort_key(row, &set, &sort, id), row["severity"].clone()))
            .collect();
        keyed.sort_by(|a, b| compare_keys(&a.0, &b.0, &sort));
        let order: Vec<&str> = keyed.iter().filter_map(|(_, s)| s.as_str()).collect();
        // Alphabetical would put `medium` before `low` and `critical` last.
        assert_eq!(
            order,
            ["critical", "high", "medium", "low", "informational"]
        );
        // A cursor carries the position; an unknown value goes after the known ones.
        let f = set.at(1).unwrap();
        assert_eq!(
            SortValue::from_json_field(&json!(4), f),
            SortValue::Num(4.0)
        );
        assert_eq!(
            SortValue::from_json_field(&json!("HIGH"), f),
            SortValue::Num(3.0)
        );
        assert_eq!(
            SortValue::from_json_field(&json!("bogus"), f),
            SortValue::Num(5.0)
        );
        assert_eq!(
            SortValue::from_json_field(&json!(true), f),
            SortValue::Missing
        );
    }

    #[test]
    fn missing_sorts_last_both_ways() {
        let a = SortValue::Num(1.0);
        assert_eq!(SortValue::Missing.cmp_dir(&a, false), Ordering::Greater);
        assert_eq!(SortValue::Missing.cmp_dir(&a, true), Ordering::Greater);
    }
}
