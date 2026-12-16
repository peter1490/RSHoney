//! A small JSON Schema checker for parameters and bodies, against the contract's schemas.
//!
//! It covers the keywords the contract uses: `$ref` (to `#/components/schemas/…`), `type`,
//! `enum`, `const`, `oneOf`/`anyOf` (at least one branch must match), `allOf`, `properties`,
//! `required`, `additionalProperties`, `items`, `minItems`/`maxItems`, `minimum`/`maximum`,
//! `minLength`/`maxLength`, `pattern` and the `uint*`/`int*`/`ip` formats. Unknown keywords are
//! ignored, so a contract addition never makes the CLI refuse a value the API accepts. The API
//! remains the authority; this check only catches mistakes before a request is sent.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};

use serde_json::{Map, Value};

/// Deepest schema nesting followed.
const MAX_DEPTH: u32 = 64;
/// Most errors reported.
const MAX_ERRORS: usize = 20;

/// Checks values against the contract's component schemas.
pub struct Validator<'a> {
    schemas: &'a Map<String, Value>,
}

fn regex_for(pattern: &str) -> Option<regex::Regex> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<regex::Regex>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = cache.lock().ok()?;
    if let Some(r) = map.get(pattern) {
        return r.clone();
    }
    let compiled = regex::RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .build()
        .ok();
    if map.len() < 4096 {
        map.insert(pattern.to_owned(), compiled.clone());
    }
    compiled
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn is_type(v: &Value, t: &str) -> bool {
    match t {
        "null" => v.is_null(),
        "boolean" => v.is_boolean(),
        "string" => v.is_string(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "number" => v.is_number(),
        "integer" => {
            v.is_i64()
                || v.is_u64()
                || v.as_f64()
                    .is_some_and(|f| f.fract() == 0.0 && f.is_finite())
        }
        _ => true,
    }
}

fn shown(v: &Value) -> String {
    let s = match v {
        Value::String(s) => format!("\"{s}\""),
        other => other.to_string(),
    };
    crate::output::sanitize::sanitize_clip(&s, 60)
}

impl<'a> Validator<'a> {
    /// A validator over `schemas` (`components.schemas`).
    pub fn new(schemas: &'a Map<String, Value>) -> Self {
        Self { schemas }
    }

    /// Follows `$ref` chains (bounded) to the schema they name.
    pub fn resolve<'s>(&'s self, mut schema: &'s Value) -> &'s Value
    where
        'a: 's,
    {
        for _ in 0..16 {
            let Some(r) = schema.get("$ref").and_then(Value::as_str) else {
                return schema;
            };
            let name = r.strip_prefix("#/components/schemas/").unwrap_or(r);
            match self.schemas.get(name) {
                Some(s) => schema = s,
                None => return schema,
            }
        }
        schema
    }

    /// The object schema a value of `schema` uses (through `$ref`, `anyOf`/`oneOf` with null,
    /// `allOf`), if any.
    pub fn object_schema<'s>(&'s self, schema: &'s Value) -> Option<&'s Value>
    where
        'a: 's,
    {
        let s = self.resolve(schema);
        if s.get("properties").is_some() {
            return Some(s);
        }
        for key in ["anyOf", "oneOf", "allOf"] {
            if let Some(branches) = s.get(key).and_then(Value::as_array) {
                for b in branches {
                    let r = self.resolve(b);
                    if r.get("properties").is_some() {
                        return Some(r);
                    }
                }
            }
        }
        None
    }

    /// The schema of property `key` of an object schema, resolved.
    pub fn property<'s>(&'s self, schema: &'s Value, key: &str) -> Option<&'s Value>
    where
        'a: 's,
    {
        let obj = self.object_schema(schema)?;
        obj.get("properties")
            .and_then(|p| p.get(key))
            .map(|p| self.resolve(p))
    }

    /// The item schema of an array schema, resolved.
    pub fn items<'s>(&'s self, schema: &'s Value) -> Option<&'s Value>
    where
        'a: 's,
    {
        let s = self.resolve(schema);
        if let Some(i) = s.get("items") {
            return Some(self.resolve(i));
        }
        for key in ["anyOf", "oneOf"] {
            if let Some(branches) = s.get(key).and_then(Value::as_array) {
                for b in branches {
                    if let Some(i) = self.resolve(b).get("items") {
                        return Some(self.resolve(i));
                    }
                }
            }
        }
        None
    }

    /// Checks `value` against `schema`; returns the problems found (at most twenty), each as
    /// `<path>: <message>`.
    pub fn validate(&self, schema: &Value, value: &Value) -> Vec<String> {
        let mut errs = Vec::new();
        self.check(schema, value, "", 0, &mut errs);
        errs
    }

    /// Whether `value` matches `schema`.
    pub fn matches(&self, schema: &Value, value: &Value) -> bool {
        self.validate(schema, value).is_empty()
    }

    fn push(errs: &mut Vec<String>, path: &str, msg: String) {
        if errs.len() < MAX_ERRORS {
            let at = if path.is_empty() { "value" } else { path };
            errs.push(format!("{at}: {msg}"));
        }
    }

    fn check(&self, schema: &Value, value: &Value, path: &str, depth: u32, errs: &mut Vec<String>) {
        if depth > MAX_DEPTH || errs.len() >= MAX_ERRORS {
            return;
        }
        let schema = self.resolve(schema);
        let Some(s) = schema.as_object() else {
            if schema == &Value::Bool(false) {
                Self::push(errs, path, "no value is allowed here".to_owned());
            }
            return;
        };
        if let Some(t) = s.get("type") {
            let ok = match t {
                Value::String(t) => is_type(value, t),
                Value::Array(ts) => ts
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|t| is_type(value, t)),
                _ => true,
            };
            if !ok {
                Self::push(
                    errs,
                    path,
                    format!(
                        "expected {}, found {}",
                        t.to_string().replace('"', ""),
                        type_name(value)
                    ),
                );
                return;
            }
        }
        if let Some(c) = s.get("const")
            && c != value
        {
            Self::push(errs, path, format!("expected {}", shown(c)));
            return;
        }
        if let Some(e) = s.get("enum").and_then(Value::as_array)
            && !e.contains(value)
        {
            let allowed: Vec<String> = e.iter().take(30).map(shown).collect();
            Self::push(
                errs,
                path,
                format!("expected one of {}", allowed.join(", ")),
            );
            return;
        }
        for key in ["anyOf", "oneOf"] {
            if let Some(branches) = s.get(key).and_then(Value::as_array) {
                let any = branches.iter().any(|b| {
                    let mut e = Vec::new();
                    self.check(b, value, path, depth + 1, &mut e);
                    e.is_empty()
                });
                if !any {
                    let consts: Vec<String> = branches
                        .iter()
                        .filter_map(|b| self.resolve(b).get("const"))
                        .take(30)
                        .map(shown)
                        .collect();
                    if !consts.is_empty() && consts.len() == branches.len() {
                        Self::push(errs, path, format!("expected one of {}", consts.join(", ")));
                    } else {
                        // Report the closest branch: the one with the fewest problems.
                        let mut best: Option<Vec<String>> = None;
                        for b in branches {
                            let mut e = Vec::new();
                            self.check(b, value, path, depth + 1, &mut e);
                            if best.as_ref().is_none_or(|x| e.len() < x.len()) {
                                best = Some(e);
                            }
                        }
                        match best {
                            Some(e) if !e.is_empty() => {
                                for m in e {
                                    if errs.len() < MAX_ERRORS {
                                        errs.push(m);
                                    }
                                }
                            }
                            _ => Self::push(errs, path, "matches no allowed form".to_owned()),
                        }
                    }
                    return;
                }
            }
        }
        if let Some(all) = s.get("allOf").and_then(Value::as_array) {
            for b in all {
                self.check(b, value, path, depth + 1, errs);
            }
        }
        match value {
            Value::String(st) => self.check_string(s, st, path, errs),
            Value::Number(_) => Self::check_number(s, value, path, errs),
            Value::Array(items) => {
                let n = items.len() as u64;
                if let Some(min) = s.get("minItems").and_then(Value::as_u64)
                    && n < min
                {
                    Self::push(errs, path, format!("at least {min} items"));
                }
                if let Some(max) = s.get("maxItems").and_then(Value::as_u64)
                    && n > max
                {
                    Self::push(errs, path, format!("at most {max} items"));
                }
                if let Some(is) = s.get("items") {
                    for (i, it) in items.iter().enumerate() {
                        self.check(is, it, &format!("{path}[{i}]"), depth + 1, errs);
                    }
                }
            }
            Value::Object(m) => {
                let props = s.get("properties").and_then(Value::as_object);
                if let Some(req) = s.get("required").and_then(Value::as_array) {
                    for r in req.iter().filter_map(Value::as_str) {
                        if !m.contains_key(r) {
                            Self::push(errs, path, format!("missing required field `{r}`"));
                        }
                    }
                }
                for (k, v) in m {
                    let sub = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    if let Some(ps) = props.and_then(|p| p.get(k)) {
                        self.check(ps, v, &sub, depth + 1, errs);
                    } else {
                        match s.get("additionalProperties") {
                            Some(Value::Bool(false)) => Self::push(
                                errs,
                                path,
                                format!(
                                    "unknown field `{}`",
                                    crate::output::sanitize::sanitize_clip(k, 60)
                                ),
                            ),
                            Some(ap @ Value::Object(_)) => self.check(ap, v, &sub, depth + 1, errs),
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn check_string(&self, s: &Map<String, Value>, st: &str, path: &str, errs: &mut Vec<String>) {
        let n = st.chars().count() as u64;
        if let Some(min) = s.get("minLength").and_then(Value::as_u64)
            && n < min
        {
            Self::push(errs, path, format!("at least {min} characters"));
        }
        if let Some(max) = s.get("maxLength").and_then(Value::as_u64)
            && n > max
        {
            Self::push(errs, path, format!("at most {max} characters"));
        }
        if let Some(p) = s.get("pattern").and_then(Value::as_str)
            && let Some(re) = regex_for(p)
            && !re.is_match(st)
        {
            Self::push(
                errs,
                path,
                format!(
                    "does not match the pattern {}",
                    crate::output::sanitize::sanitize_clip(p, 80)
                ),
            );
        }
        if s.get("format").and_then(Value::as_str) == Some("ip") && st.parse::<IpAddr>().is_err() {
            Self::push(errs, path, "expected an IP address".to_owned());
        }
    }

    fn check_number(s: &Map<String, Value>, v: &Value, path: &str, errs: &mut Vec<String>) {
        let f = v.as_f64().unwrap_or(0.0);
        if let Some(min) = s.get("minimum").and_then(Value::as_f64)
            && f < min
        {
            Self::push(errs, path, format!("at least {min}"));
        }
        if let Some(max) = s.get("maximum").and_then(Value::as_f64)
            && f > max
        {
            Self::push(errs, path, format!("at most {max}"));
        }
        let bound = match s.get("format").and_then(Value::as_str) {
            Some("uint8") => Some((0.0, f64::from(u8::MAX))),
            Some("uint16") => Some((0.0, f64::from(u16::MAX))),
            Some("uint32") => Some((0.0, f64::from(u32::MAX))),
            Some("int32") => Some((f64::from(i32::MIN), f64::from(i32::MAX))),
            Some("uint64") => Some((0.0, u64::MAX as f64)),
            _ => None,
        };
        if let Some((lo, hi)) = bound
            && (f < lo || f > hi)
        {
            Self::push(errs, path, format!("outside {lo}..={hi}"));
        }
    }
}

/// Converts a command-line string to the JSON value its schema expects: an integer, number or
/// boolean when the schema allows one and the text parses as one, otherwise a string.
pub fn coerce(v: &Validator<'_>, schema: &Value, text: &str) -> Value {
    let types = collect_types(v, schema, 0);
    let allows = |t: &str| types.iter().any(|x| x == t);
    if allows("integer") {
        if let Ok(i) = text.parse::<i64>() {
            return Value::from(i);
        }
        if let Ok(u) = text.parse::<u64>() {
            return Value::from(u);
        }
    }
    if allows("number")
        && let Ok(f) = text.parse::<f64>()
        && f.is_finite()
        && let Some(n) = serde_json::Number::from_f64(f)
    {
        return Value::Number(n);
    }
    if allows("boolean") && (text == "true" || text == "false") {
        return Value::Bool(text == "true");
    }
    Value::String(text.to_owned())
}

fn collect_types(v: &Validator<'_>, schema: &Value, depth: u32) -> Vec<String> {
    if depth > 8 {
        return Vec::new();
    }
    let s = v.resolve(schema);
    let mut out = Vec::new();
    match s.get("type") {
        Some(Value::String(t)) => out.push(t.clone()),
        Some(Value::Array(ts)) => {
            out.extend(ts.iter().filter_map(Value::as_str).map(str::to_owned))
        }
        _ => {}
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(b) = s.get(key).and_then(Value::as_array) {
            for x in b {
                out.extend(collect_types(v, x, depth + 1));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn contract_validator() -> Option<&'static crate::contract::Contract> {
        crate::contract::contract().ok()
    }

    #[test]
    fn checks_a_decoy_body() {
        let Some(c) = contract_validator() else {
            return;
        };
        let v = c.validator();
        let schema = json!({"$ref": "#/components/schemas/Decoy"});
        let good = json!({
            "id": "dcy_0aaaaaaaaaaaaaaaaaaaaaaaaa",
            "persona": "prs_0aaaaaaaaaaaaaaaaaaaaaaaaa",
            "profiles": [], "addresses": ["192.0.2.1"], "sensor_group": "g",
            "exposure": "internal", "lifecycle": "draft"
        });
        assert_eq!(v.validate(&schema, &good), Vec::<String>::new());
        let mut bad = good.clone();
        bad["exposure"] = json!("everywhere");
        bad["addresses"] = json!(["not-an-ip"]);
        bad["extra"] = json!(1);
        let errs = v.validate(&schema, &bad);
        assert!(errs.iter().any(|e| e.contains("exposure")), "{errs:?}");
        assert!(errs.iter().any(|e| e.contains("addresses[0]")), "{errs:?}");
        assert!(
            errs.iter().any(|e| e.contains("unknown field `extra`")),
            "{errs:?}"
        );
    }

    #[test]
    fn coerces_parameters() {
        let Some(c) = contract_validator() else {
            return;
        };
        let v = c.validator();
        let limit = json!({"type": ["integer", "null"], "minimum": 1, "maximum": 500});
        assert_eq!(coerce(&v, &limit, "50"), json!(50));
        assert!(!v.matches(&limit, &coerce(&v, &limit, "501")));
        assert!(!v.matches(&limit, &coerce(&v, &limit, "abc")));
        let id = json!({"$ref": "#/components/schemas/DecoyId"});
        assert!(v.matches(&id, &coerce(&v, &id, "dcy_0aaaaaaaaaaaaaaaaaaaaaaaaa")));
        assert!(!v.matches(&id, &coerce(&v, &id, "../admin")));
    }
}
