//! Dotted field paths over JSON events, and group-key expressions.
//!
//! A path such as `rshoney.decoy.id` is resolved against nested objects. At every level the
//! longest literal key wins, so flattened documents (`{"rshoney.decoy.id": "…"}`) and mixed
//! ones resolve too. Arrays on the way are traversed (one level), so
//! `rshoney.http.request_headers.name` yields every header name. A leaf array yields its
//! elements. `null` never yields a value.

use std::fmt;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Maximum number of segments in a path.
pub const MAX_SEGMENTS: usize = 16;
/// Maximum length of one segment.
pub const MAX_SEGMENT_LEN: usize = 128;

/// A compiled dotted path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldPath {
    raw: String,
    /// `joined[i][j - i - 1]` is `segments[i..j].join(".")`.
    joined: Vec<Vec<String>>,
    len: usize,
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl FieldPath {
    /// Parses and validates a path.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("empty field path".into());
        }
        let segs: Vec<&str> = raw.split('.').collect();
        if segs.len() > MAX_SEGMENTS {
            return Err(format!(
                "field path {raw:?} has {} segments (maximum {MAX_SEGMENTS})",
                segs.len()
            ));
        }
        for s in &segs {
            if s.is_empty() {
                return Err(format!("field path {raw:?} has an empty segment"));
            }
            if s.len() > MAX_SEGMENT_LEN {
                return Err(format!(
                    "field path {raw:?} has a segment longer than 128 bytes"
                ));
            }
            if s.chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '|' | '{' | '}'))
            {
                return Err(format!(
                    "field path {raw:?}: segment {s:?} contains whitespace, a control character, '|', '{{' or '}}'"
                ));
            }
        }
        let len = segs.len();
        let mut joined = Vec::with_capacity(len);
        for i in 0..len {
            let mut row = Vec::with_capacity(len - i);
            for j in (i + 1)..=len {
                row.push(segs[i..j].join("."));
            }
            joined.push(row);
        }
        Ok(Self {
            raw: raw.to_owned(),
            joined,
            len,
        })
    }

    /// The path as written.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Resolves every non-null value at this path, at most `max` of them.
    pub fn resolve<'a>(&self, root: &'a Value, max: usize) -> Vec<&'a Value> {
        let mut out = Vec::new();
        let mut budget = max.max(1).saturating_mul(4);
        self.walk(root, 0, false, max, &mut budget, &mut out);
        out
    }

    /// The first non-null value at this path.
    pub fn first<'a>(&self, root: &'a Value) -> Option<&'a Value> {
        self.resolve(root, 1).into_iter().next()
    }

    /// True when the path resolves to at least one non-null value.
    pub fn exists(&self, root: &Value) -> bool {
        !self.resolve(root, 1).is_empty()
    }

    fn walk<'a>(
        &self,
        v: &'a Value,
        i: usize,
        in_array: bool,
        max: usize,
        budget: &mut usize,
        out: &mut Vec<&'a Value>,
    ) {
        if out.len() >= max || *budget == 0 {
            return;
        }
        *budget -= 1;
        if i >= self.len {
            match v {
                Value::Null => {}
                Value::Array(items) => {
                    for item in items {
                        if out.len() >= max {
                            break;
                        }
                        if !item.is_null() {
                            out.push(item);
                        }
                    }
                }
                other => out.push(other),
            }
            return;
        }
        match v {
            Value::Object(map) => {
                let Some(row) = self.joined.get(i) else {
                    return;
                };
                // Longest literal key first.
                for (k, key) in row.iter().enumerate().rev() {
                    if let Some(child) = map.get(key.as_str()) {
                        self.walk(child, i + k + 1, false, max, budget, out);
                        return;
                    }
                }
            }
            Value::Array(items) if !in_array => {
                for item in items {
                    if out.len() >= max || *budget == 0 {
                        break;
                    }
                    self.walk(item, i, true, max, budget, out);
                }
            }
            _ => {}
        }
    }
}

/// A group-key component: one path or a coalescing list (`rshoney.actor.id || source.ip`),
/// whose first alternative that resolves wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyExpr {
    raw: String,
    alternatives: Vec<FieldPath>,
}

impl fmt::Display for KeyExpr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Rendering of a key component whose paths all resolved to nothing.
pub const MISSING: &str = "(none)";

impl KeyExpr {
    /// Parses `path` or `path || path || …` (at most 8 alternatives).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let parts: Vec<&str> = raw.split("||").map(str::trim).collect();
        if parts.len() > 8 {
            return Err(format!("key {raw:?} has more than 8 alternatives"));
        }
        let alternatives = parts
            .iter()
            .map(|p| FieldPath::parse(p))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            raw: raw.to_owned(),
            alternatives,
        })
    }

    /// The expression as written.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// The alternatives, in order.
    pub fn alternatives(&self) -> &[FieldPath] {
        &self.alternatives
    }

    /// Renders the component for `doc`: the values of the first alternative that resolves,
    /// joined by `,`, each capped to `max_len` bytes; [`MISSING`] when none resolves.
    pub fn render(&self, doc: &Value, max_values: usize, max_len: usize) -> String {
        for alt in &self.alternatives {
            let vals = alt.resolve(doc, max_values);
            if !vals.is_empty() {
                let parts: Vec<String> = vals.iter().filter_map(|v| scalar_string(v)).collect();
                if parts.is_empty() {
                    continue;
                }
                return cap_key_part(&parts.join(","), max_len);
            }
        }
        MISSING.to_owned()
    }

    /// True when some alternative resolves.
    pub fn present(&self, doc: &Value) -> bool {
        self.alternatives.iter().any(|a| a.exists(doc))
    }
}

/// Renders a scalar JSON value as a string; objects become `{object}`, null is `None`.
pub fn scalar_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Array(_) => Some("[array]".to_owned()),
        Value::Object(_) => Some("{object}".to_owned()),
    }
}

/// Caps a key part at `max_len` bytes. Longer values keep a prefix plus a SHA-256 tag, so
/// distinct long values stay distinct.
pub fn cap_key_part(s: &str, max_len: usize) -> String {
    let max_len = max_len.max(32);
    if s.len() <= max_len {
        return s.to_owned();
    }
    let keep = floor_char_boundary(s, max_len - 20);
    let digest = Sha256::digest(s.as_bytes());
    format!("{}…#{}", &s[..keep], hex::encode(&digest[..8]))
}

/// Largest index `<= i` that is a char boundary of `s`.
pub fn floor_char_boundary(s: &str, i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    let mut j = i;
    while j > 0 && !s.is_char_boundary(j) {
        j -= 1;
    }
    j
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn nested_flat_and_mixed() {
        let p = FieldPath::parse("rshoney.decoy.id").unwrap();
        assert_eq!(
            p.first(&json!({"rshoney": {"decoy": {"id": "d1"}}})),
            Some(&json!("d1"))
        );
        assert_eq!(
            p.first(&json!({"rshoney.decoy.id": "d2"})),
            Some(&json!("d2"))
        );
        assert_eq!(
            p.first(&json!({"rshoney": {"decoy.id": "d3"}})),
            Some(&json!("d3"))
        );
        assert_eq!(p.first(&json!({"rshoney": {"decoy": null}})), None);
        assert_eq!(p.first(&json!(17)), None);
    }

    #[test]
    fn arrays_fan_out() {
        let p = FieldPath::parse("h.name").unwrap();
        let doc = json!({"h": [{"name": "A"}, {"name": "B"}, {"x": 1}]});
        assert_eq!(p.resolve(&doc, 10), vec![&json!("A"), &json!("B")]);
        let leaf = FieldPath::parse("v").unwrap();
        assert_eq!(
            leaf.resolve(&json!({"v": ["a", null, "b"]}), 10),
            vec![&json!("a"), &json!("b")]
        );
        assert_eq!(leaf.resolve(&json!({"v": ["a", "b", "c"]}), 2).len(), 2);
        // Nested arrays at intermediate levels are not descended.
        assert!(p.resolve(&json!({"h": [[{"name": "A"}]]}), 10).is_empty());
    }

    #[test]
    fn bad_paths() {
        assert!(FieldPath::parse("").is_err());
        assert!(FieldPath::parse("a..b").is_err());
        assert!(FieldPath::parse("a b").is_err());
        assert!(FieldPath::parse(&"a.".repeat(20)).is_err());
        assert!(FieldPath::parse("@timestamp").is_ok());
    }

    #[test]
    fn key_coalesce_and_cap() {
        let k = KeyExpr::parse("rshoney.actor.id || source.ip").unwrap();
        assert_eq!(
            k.render(&json!({"source": {"ip": "203.0.113.5"}}), 8, 256),
            "203.0.113.5"
        );
        assert_eq!(
            k.render(
                &json!({"rshoney": {"actor": {"id": "act_1"}}, "source": {"ip": "x"}}),
                8,
                256
            ),
            "act_1"
        );
        assert_eq!(k.render(&json!({}), 8, 256), MISSING);
        let long = "é".repeat(300);
        let a = cap_key_part(&long, 64);
        assert!(a.len() <= 64 + 30);
        assert_ne!(a, cap_key_part(&format!("{long}x"), 64));
    }
}
