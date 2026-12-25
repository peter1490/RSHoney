//! The API contract (schemas/openapi.json, read-only) and a small JSON Schema validator covering
//! the keywords the `assist` schemas use: `$ref`, `type`, `properties`, `required`, `items`,
//! `anyOf`, `oneOf`, `const`, `enum`, `pattern`, `format` (`ip`, `date-time`), `minimum`,
//! `maximum`, `minLength`, `maxLength`.

use std::net::IpAddr;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

/// The parsed contract.
pub struct Contract {
    pub doc: Value,
}

/// The contract's `Timestamp`: RFC 3339 in UTC (`Z`), with 0, 3, 6 or 9 fractional digits.
fn timestamp_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.(\d{3}|\d{6}|\d{9}))?Z$")
            .expect("static regex")
    })
}

impl Contract {
    pub fn get() -> &'static Contract {
        static C: OnceLock<Contract> = OnceLock::new();
        C.get_or_init(|| {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schemas/openapi.json");
            let text = std::fs::read_to_string(path).expect("schemas/openapi.json is readable");
            Contract {
                doc: serde_json::from_str(&text).expect("the contract parses"),
            }
        })
    }

    /// `(path template, method, operation)` of every operation tagged `assist`.
    pub fn assist_ops(&self) -> Vec<(String, String, Value)> {
        let mut out = Vec::new();
        if let Some(paths) = self.doc["paths"].as_object() {
            for (p, ops) in paths {
                if let Some(ops) = ops.as_object() {
                    for (m, op) in ops {
                        let tagged = op["tags"]
                            .as_array()
                            .is_some_and(|t| t.iter().any(|x| x == "assist"));
                        if tagged {
                            out.push((p.clone(), m.clone(), op.clone()));
                        }
                    }
                }
            }
        }
        out
    }

    /// Every operation the server may request: the `assist` ones and the operations of the
    /// opt-in tools, by operation identifier.
    pub fn allowed_ops(&self) -> Vec<(String, String, Value)> {
        let opt_in: Vec<&str> = rsh_mcp::ToolName::OPT_IN
            .iter()
            .map(|t| t.operation_id())
            .collect();
        let mut out = self.assist_ops();
        if let Some(paths) = self.doc["paths"].as_object() {
            for (p, ops) in paths {
                if let Some(ops) = ops.as_object() {
                    for (m, op) in ops {
                        if op["operationId"]
                            .as_str()
                            .is_some_and(|id| opt_in.contains(&id))
                        {
                            out.push((p.clone(), m.clone(), op.clone()));
                        }
                    }
                }
            }
        }
        out
    }

    /// The response schema of status 200 of the operation `id`.
    pub fn response_schema(&self, id: &str) -> Value {
        self.allowed_ops()
            .into_iter()
            .find(|(_, _, op)| op["operationId"] == id)
            .map(|(_, _, op)| {
                op["responses"]["200"]["content"]["application/json"]["schema"].clone()
            })
            .unwrap_or_else(|| panic!("{id} is not an allowed operation"))
    }

    pub fn schema(&self, name: &str) -> &Value {
        &self.doc["components"]["schemas"][name]
    }

    fn resolve<'a>(&'a self, s: &'a Value) -> &'a Value {
        match s.get("$ref").and_then(Value::as_str) {
            Some(r) => {
                let name = r.rsplit('/').next().unwrap_or_default();
                self.schema(name)
            }
            None => s,
        }
    }

    /// Validates `v` against `s`. With `closed`, objects may only hold declared properties.
    pub fn validate(&self, s: &Value, v: &Value, at: &str, closed: bool) -> Result<(), String> {
        if s.get("$ref").is_some() {
            return self.validate(self.resolve(s), v, at, closed);
        }
        if let Some(any) = s.get("anyOf").and_then(Value::as_array)
            && !any.iter().any(|b| self.validate(b, v, at, closed).is_ok())
        {
            return Err(format!("{at}: matches no anyOf branch"));
        }
        if let Some(one) = s.get("oneOf").and_then(Value::as_array) {
            let n = one
                .iter()
                .filter(|b| self.validate(b, v, at, closed).is_ok())
                .count();
            if n != 1 {
                return Err(format!("{at}: matches {n} oneOf branches"));
            }
        }
        if let Some(c) = s.get("const")
            && c != v
        {
            return Err(format!("{at}: not the constant {c}"));
        }
        if let Some(e) = s.get("enum").and_then(Value::as_array)
            && !e.contains(v)
        {
            return Err(format!("{at}: not in the enumeration"));
        }
        if let Some(t) = s.get("type") {
            let types: Vec<&str> = match t {
                Value::String(x) => vec![x.as_str()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                _ => vec![],
            };
            let ok = types.iter().any(|t| match *t {
                "null" => v.is_null(),
                "boolean" => v.is_boolean(),
                "integer" => v.is_i64() || v.is_u64(),
                "number" => v.is_number(),
                "string" => v.is_string(),
                "array" => v.is_array(),
                "object" => v.is_object(),
                _ => false,
            });
            if !ok {
                return Err(format!("{at}: type is not {types:?}"));
            }
        }
        if let Some(x) = v.as_str() {
            if let Some(p) = s.get("pattern").and_then(Value::as_str) {
                let re = Regex::new(p).map_err(|e| format!("{at}: bad pattern {e}"))?;
                if !re.is_match(x) {
                    return Err(format!("{at}: does not match {p}"));
                }
            }
            match s.get("format").and_then(Value::as_str) {
                Some("ip") if x.parse::<IpAddr>().is_err() => {
                    return Err(format!("{at}: not an IP address"));
                }
                Some("date-time") if !timestamp_re().is_match(x) => {
                    return Err(format!("{at}: not a contract timestamp: {x}"));
                }
                _ => {}
            }
            let n = x.chars().count() as u64;
            if s.get("minLength")
                .and_then(Value::as_u64)
                .is_some_and(|m| n < m)
                || s.get("maxLength")
                    .and_then(Value::as_u64)
                    .is_some_and(|m| n > m)
            {
                return Err(format!("{at}: length out of range"));
            }
        }
        if let Some(n) = v.as_f64()
            && (s
                .get("minimum")
                .and_then(Value::as_f64)
                .is_some_and(|m| n < m)
                || s.get("maximum")
                    .and_then(Value::as_f64)
                    .is_some_and(|m| n > m))
        {
            return Err(format!("{at}: number out of range"));
        }
        if let (Some(items), Some(a)) = (s.get("items"), v.as_array()) {
            for (i, x) in a.iter().enumerate() {
                self.validate(items, x, &format!("{at}[{i}]"), closed)?;
            }
        }
        if let Some(o) = v.as_object() {
            if let Some(req) = s.get("required").and_then(Value::as_array) {
                for r in req.iter().filter_map(Value::as_str) {
                    if !o.contains_key(r) {
                        return Err(format!("{at}: missing required `{r}`"));
                    }
                }
            }
            if let Some(props) = s.get("properties").and_then(Value::as_object) {
                for (k, x) in o {
                    match props.get(k) {
                        Some(ps) => self.validate(ps, x, &format!("{at}.{k}"), closed)?,
                        None if closed => return Err(format!("{at}: undeclared property `{k}`")),
                        None => {}
                    }
                }
            }
        }
        Ok(())
    }

    /// Checks one HTTP request against the contract; returns the operation identifier.
    pub fn check_request(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
    ) -> Result<String, String> {
        if method != "GET" {
            return Err(format!("method {method} is not allowed"));
        }
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        for (template, m, op) in self.allowed_ops() {
            if m != "get" {
                continue;
            }
            let tsegs: Vec<&str> = template.trim_start_matches('/').split('/').collect();
            if tsegs.len() != segs.len() {
                continue;
            }
            let mut params = Vec::new();
            let matched = tsegs.iter().zip(&segs).all(|(t, s)| {
                if let Some(name) = t.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
                    params.push((name.to_owned(), percent_decode(s)));
                    true
                } else {
                    t == s
                }
            });
            if !matched {
                continue;
            }
            let op_id = op["operationId"].as_str().unwrap_or_default().to_owned();
            let declared = op["parameters"].as_array().cloned().unwrap_or_default();
            let find = |name: &str, loc: &str| {
                declared
                    .iter()
                    .find(|p| p["name"] == name && p["in"] == loc)
                    .cloned()
            };
            for (name, value) in params {
                let p = find(&name, "path").ok_or(format!("undeclared path parameter {name}"))?;
                self.check_param(&op_id, &p, &value)?;
                if name == "vuln" && !(1..=64).contains(&value.chars().count()) {
                    return Err("vuln: 1-64 characters (operation description)".into());
                }
            }
            if let Some(q) = query {
                let url =
                    reqwest::Url::parse(&format!("http://h/?{q}")).map_err(|e| e.to_string())?;
                let mut seen = std::collections::HashSet::new();
                for (k, v) in url.query_pairs() {
                    if !seen.insert(k.to_string()) {
                        return Err(format!("{op_id}: repeated query parameter {k}"));
                    }
                    let p = find(&k, "query")
                        .ok_or(format!("{op_id}: undeclared query parameter {k}"))?;
                    if k == "format" {
                        return Err(format!("{op_id}: exports (`format`) are never requested"));
                    }
                    if k == "q" && v.len() > 4096 {
                        return Err(format!("{op_id}: q longer than 4096 bytes"));
                    }
                    self.check_param(&op_id, &p, &v)?;
                }
            }
            return Ok(op_id);
        }
        Err(format!(
            "{path} is not an operation this server may request"
        ))
    }

    fn check_param(&self, op: &str, p: &Value, raw: &str) -> Result<(), String> {
        let schema = &p["schema"];
        let wants_int = schema_allows(self, schema, "integer");
        let v = if wants_int {
            raw.parse::<i64>()
                .map(Value::from)
                .map_err(|_| format!("{op}: {} is not an integer", p["name"]))?
        } else {
            Value::String(raw.to_owned())
        };
        self.validate(
            schema,
            &v,
            &format!("{op}.{}", p["name"].as_str().unwrap_or("?")),
            false,
        )
    }
}

fn schema_allows(c: &Contract, s: &Value, ty: &str) -> bool {
    let s = c.resolve(s);
    let direct = match &s["type"] {
        Value::String(x) => x == ty,
        Value::Array(a) => a.iter().any(|x| x == ty),
        _ => false,
    };
    direct
        || s["anyOf"]
            .as_array()
            .is_some_and(|a| a.iter().any(|b| schema_allows(c, b, ty)))
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
