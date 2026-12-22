//! The operation table, built from the API contract (`schemas/openapi.json`).
//!
//! A copy of the contract is vendored in `contract/openapi.json` and embedded at compile time;
//! a test fails when it differs from `schemas/openapi.json` (refresh it with
//! `RSH_UPDATE_CONTRACT=1 cargo test contract_copy`). Parsing is tolerant: unknown keys,
//! operations and schema keywords are ignored, so additions to the contract never break the CLI.

pub mod schema;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde_json::{Map, Value};

/// The embedded contract text.
pub const EMBEDDED: &str = include_str!("../../contract/openapi.json");

/// HTTP methods the table knows.
const METHODS: [&str; 6] = ["get", "put", "post", "delete", "patch", "head"];

/// Where a parameter goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamIn {
    /// A path segment.
    Path,
    /// The query string.
    Query,
    /// A request header.
    Header,
}

/// A declared parameter.
#[derive(Clone, Debug)]
pub struct Param {
    /// Name.
    pub name: String,
    /// Location.
    pub location: ParamIn,
    /// Whether it is required.
    pub required: bool,
    /// JSON Schema of the value.
    pub schema: Value,
    /// Description.
    pub description: String,
}

/// A declared success response.
#[derive(Clone, Debug)]
pub struct Success {
    /// Status code.
    pub status: u16,
    /// Media types (in contract order) and their schemas.
    pub content: Vec<(String, Option<Value>)>,
    /// Whether the response carries an `ETag`.
    pub etag: bool,
}

/// Declared access (`x-rsh-access`).
#[derive(Clone, Debug, Default)]
pub struct Access {
    /// `public`, `authenticated`, `node`, `permission` or `any_of`.
    pub kind: String,
    /// Permissions named.
    pub permissions: Vec<String>,
}

/// One operation of the contract.
#[derive(Clone, Debug)]
pub struct Operation {
    /// `operationId`.
    pub id: String,
    /// Upper-case HTTP method.
    pub method: String,
    /// Path template (`/api/v1/decoys/{id}`).
    pub path: String,
    /// Summary.
    pub summary: String,
    /// Description.
    pub description: String,
    /// Module (first tag).
    pub module: String,
    /// Parameters (path, query, header).
    pub params: Vec<Param>,
    /// JSON body schema, when the operation takes a body.
    pub body: Option<Value>,
    /// Whether the body is required.
    pub body_required: bool,
    /// Success responses.
    pub success: Vec<Success>,
    /// Declared problem codes (`x-rsh-error-codes`).
    pub error_codes: Vec<String>,
    /// Declared access.
    pub access: Access,
    /// Audit class (`none`, `write`, `sensitive_read`).
    pub audit: String,
    /// A list operation (field catalog, filter, cursor paging, export).
    pub list: bool,
    /// A streaming operation (`text/event-stream`).
    pub stream: bool,
    /// The success response carries a secret shown once or revealed on request.
    pub secret: bool,
}

impl Operation {
    /// Whether the method reads without changing anything (and may be retried).
    pub fn is_read(&self) -> bool {
        self.method == "GET" || self.method == "HEAD"
    }

    /// Parameters at `location`.
    pub fn params_in(&self, location: ParamIn) -> impl Iterator<Item = &Param> {
        self.params.iter().filter(move |p| p.location == location)
    }

    /// The parameter `name` at `location`.
    pub fn param(&self, location: ParamIn, name: &str) -> Option<&Param> {
        self.params
            .iter()
            .find(|p| p.location == location && p.name.eq_ignore_ascii_case(name))
    }

    /// Whether `If-Match` is required.
    pub fn requires_if_match(&self) -> bool {
        self.param(ParamIn::Header, "If-Match")
            .is_some_and(|p| p.required)
    }

    /// Whether the operation pages by cursor.
    pub fn pages(&self) -> bool {
        self.param(ParamIn::Query, "cursor").is_some()
    }

    /// Media types of the success responses (for `Accept`).
    pub fn success_types(&self) -> Vec<&str> {
        let mut v: Vec<&str> = Vec::new();
        for s in &self.success {
            for (t, _) in &s.content {
                if !v.contains(&t.as_str()) {
                    v.push(t.as_str());
                }
            }
        }
        v
    }

    /// Whether any success response is JSON.
    pub fn returns_json(&self) -> bool {
        self.success_types().contains(&"application/json")
    }

    /// The access as one line (`permission: decoys.deploy_internal`).
    pub fn access_line(&self) -> String {
        if self.access.permissions.is_empty() {
            self.access.kind.clone()
        } else {
            format!(
                "{}: {}",
                self.access.kind,
                self.access.permissions.join(", ")
            )
        }
    }
}

/// The parsed contract.
#[derive(Debug)]
pub struct Contract {
    /// Operations by id.
    pub ops: BTreeMap<String, Operation>,
    /// `components.schemas`.
    pub schemas: Map<String, Value>,
    /// `info.version`.
    pub version: String,
}

static CONTRACT: OnceLock<Result<Contract, String>> = OnceLock::new();

/// The embedded contract, parsed once.
pub fn contract() -> Result<&'static Contract, String> {
    CONTRACT
        .get_or_init(|| Contract::from_json(EMBEDDED))
        .as_ref()
        .map_err(Clone::clone)
}

fn str_of(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn parse_param(v: &Value) -> Option<Param> {
    let o = v.as_object()?;
    let location = match o.get("in")?.as_str()? {
        "path" => ParamIn::Path,
        "query" => ParamIn::Query,
        "header" => ParamIn::Header,
        _ => return None,
    };
    Some(Param {
        name: o.get("name")?.as_str()?.to_owned(),
        location,
        required: o.get("required").and_then(Value::as_bool).unwrap_or(false)
            || location == ParamIn::Path,
        schema: o.get("schema").cloned().unwrap_or(Value::Bool(true)),
        description: str_of(o.get("description")),
    })
}

/// Levenshtein distance of two short ASCII strings, when at most `max`.
fn edit_distance(a: &str, b: &str, max: usize) -> Option<usize> {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() > 128 || b.len() > 128 || a.len().abs_diff(b.len()) > max {
        return None;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur[j + 1] = sub.min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev.last().copied().filter(|d| *d <= max)
}

impl Contract {
    /// Parses a contract document.
    pub fn from_json(text: &str) -> Result<Contract, String> {
        let doc: Value =
            serde_json::from_str(text).map_err(|e| format!("the contract is not JSON: {e}"))?;
        let schemas = doc
            .pointer("/components/schemas")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let secret_re = regex::Regex::new(r"(?i)\bonce\b|\breveal|with its secret")
            .map_err(|e| e.to_string())?;
        let is_secret_schema = |s: &Value| -> bool {
            let name = s
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.rsplit('/').next())
                .unwrap_or_default();
            schemas
                .get(name)
                .and_then(|c| c.get("description"))
                .and_then(Value::as_str)
                .is_some_and(|d| secret_re.is_match(d))
        };
        let mut ops = BTreeMap::new();
        let paths = doc
            .get("paths")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        for (path, item) in &paths {
            let Some(item) = item.as_object() else {
                continue;
            };
            let shared: Vec<Param> = item
                .get("parameters")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(parse_param).collect())
                .unwrap_or_default();
            for m in METHODS {
                let Some(op) = item.get(m).and_then(Value::as_object) else {
                    continue;
                };
                let Some(id) = op.get("operationId").and_then(Value::as_str) else {
                    continue;
                };
                let mut params = shared.clone();
                for p in op
                    .get("parameters")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(parse_param).collect::<Vec<_>>())
                    .unwrap_or_default()
                {
                    params.retain(|q| !(q.name == p.name && q.location == p.location));
                    params.push(p);
                }
                let body = op
                    .get("requestBody")
                    .and_then(|b| b.pointer("/content/application~1json/schema"))
                    .cloned();
                let body_required = op
                    .get("requestBody")
                    .and_then(|b| b.get("required"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let mut success = Vec::new();
                let mut secret = false;
                if let Some(resp) = op.get("responses").and_then(Value::as_object) {
                    for (status, r) in resp {
                        let Ok(code) = status.parse::<u16>() else {
                            continue;
                        };
                        if !(200..300).contains(&code) {
                            continue;
                        }
                        let content: Vec<(String, Option<Value>)> = r
                            .get("content")
                            .and_then(Value::as_object)
                            .map(|c| {
                                c.iter()
                                    .map(|(t, v)| (t.clone(), v.get("schema").cloned()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        for (_, s) in &content {
                            if s.as_ref().is_some_and(is_secret_schema) {
                                secret = true;
                            }
                        }
                        let etag = r
                            .get("headers")
                            .and_then(Value::as_object)
                            .is_some_and(|h| h.keys().any(|k| k.eq_ignore_ascii_case("etag")));
                        success.push(Success {
                            status: code,
                            content,
                            etag,
                        });
                    }
                }
                let access = op
                    .get("x-rsh-access")
                    .map(|a| Access {
                        kind: str_of(a.get("kind")),
                        permissions: a
                            .get("permissions")
                            .and_then(Value::as_array)
                            .map(|p| {
                                p.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                    .unwrap_or_default();
                let stream = op
                    .get("x-rsh-stream")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || success
                        .iter()
                        .any(|s| s.content.iter().any(|(t, _)| t == "text/event-stream"));
                ops.insert(
                    id.to_owned(),
                    Operation {
                        id: id.to_owned(),
                        method: m.to_ascii_uppercase(),
                        path: path.clone(),
                        summary: str_of(op.get("summary")),
                        description: str_of(op.get("description")),
                        module: op
                            .get("tags")
                            .and_then(Value::as_array)
                            .and_then(|t| t.first())
                            .and_then(Value::as_str)
                            .unwrap_or("other")
                            .to_owned(),
                        params,
                        body,
                        body_required,
                        success,
                        error_codes: op
                            .get("x-rsh-error-codes")
                            .and_then(Value::as_array)
                            .map(|c| {
                                c.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default(),
                        access,
                        audit: str_of(op.get("x-rsh-audit")),
                        list: op.get("x-rsh-fields").is_some(),
                        stream,
                        secret,
                    },
                );
            }
        }
        if ops.is_empty() {
            return Err("the contract declares no operations".to_owned());
        }
        Ok(Contract {
            ops,
            schemas,
            version: str_of(doc.pointer("/info/version")),
        })
    }

    /// The operation `id`.
    pub fn op(&self, id: &str) -> Option<&Operation> {
        self.ops.get(id)
    }

    /// The operation `id`, or a usage error that suggests close names.
    pub fn require(&self, id: &str) -> Result<&Operation, String> {
        if let Some(op) = self.ops.get(id) {
            return Ok(op);
        }
        let lower = id.to_ascii_lowercase();
        let mut close: Vec<(usize, &str)> = self
            .ops
            .keys()
            .filter_map(|k| {
                let kl = k.to_ascii_lowercase();
                if kl.contains(&lower) || (!kl.is_empty() && lower.contains(&kl)) {
                    return Some((0, k.as_str()));
                }
                let d = edit_distance(&lower, &kl, 3)?;
                Some((d, k.as_str()))
            })
            .collect();
        close.sort();
        let close: Vec<&str> = close.into_iter().take(5).map(|(_, k)| k).collect();
        let shown = crate::output::sanitize::sanitize_clip(id, 80);
        if close.is_empty() {
            Err(format!(
                "no operation `{shown}` in the contract (see `rsh api --list`)"
            ))
        } else {
            Err(format!(
                "no operation `{shown}` in the contract; did you mean: {}?",
                close.join(", ")
            ))
        }
    }

    /// A validator over this contract's schemas.
    pub fn validator(&self) -> schema::Validator<'_> {
        schema::Validator::new(&self.schemas)
    }

    /// The component schema `name`.
    pub fn schema(&self, name: &str) -> Option<&Value> {
        self.schemas.get(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_contract_parses() {
        let c = contract();
        assert!(c.is_ok(), "{:?}", c.err());
        let Ok(c) = c else { return };
        assert!(c.ops.len() >= 200);
        let op = c.op("replaceDecoy");
        assert!(op.is_some());
        let Some(op) = op else { return };
        assert_eq!(op.method, "PUT");
        assert!(op.requires_if_match());
        assert!(op.body.is_some());
        assert!(op.error_codes.iter().any(|c| c == "approval_required"));
        assert!(c.op("listDecoys").is_some_and(|o| o.list && o.pages()));
        assert!(c.op("streamSessions").is_some_and(|o| o.stream));
    }

    /// The secret operations found from the contract wording (the console keeps a hand-written
    /// list in `console/src/api/secrets.ts`; it lacks `rotateNodeCredential` at this writing).
    #[test]
    fn secret_operations() {
        let Ok(c) = contract() else { return };
        let found: Vec<&str> = c
            .ops
            .values()
            .filter(|o| o.secret)
            .map(|o| o.id.as_str())
            .collect();
        assert_eq!(
            found,
            vec![
                "createApiKey",
                "createFeedKey",
                "createHoneytoken",
                "createLabWorker",
                "createWebhook",
                "issueFarmNodeCredential",
                "issueSensorCredential",
                "revealCredentialSecret",
                "revealHoneytokenValue",
                "rotateNodeCredential",
                "rotateWebhookSecret",
            ]
        );
    }

    #[test]
    fn tolerates_additions() {
        let doc = r#"{"info":{"version":"9"},"paths":{"/x/{id}":{
            "parameters":[{"name":"id","in":"path","schema":{"type":"string"}}],
            "trace":{"operationId":"ignored"},
            "get":{"operationId":"getX","x-new":1,"responses":{"200":{"content":{"application/json":{}}},"default":{}}}}}}"#;
        let c = Contract::from_json(doc);
        assert!(c.is_ok());
        let Ok(c) = c else { return };
        assert_eq!(c.ops.len(), 1);
        assert!(
            c.op("getX")
                .is_some_and(|o| o.params.len() == 1 && o.returns_json())
        );
    }
}
