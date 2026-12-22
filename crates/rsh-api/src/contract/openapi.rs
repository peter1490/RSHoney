//! Builds the OpenAPI 3.1 document from the operation registry. Schemas come from `schemars`
//! (JSON Schema 2020-12, the dialect of OpenAPI 3.1) with definitions under
//! `#/components/schemas`. Keys are written sorted so the committed file diffs cleanly.

use std::collections::BTreeMap;
use std::sync::Arc;

use schemars::generate::SchemaSettings;
use schemars::{Schema, SchemaGenerator};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::{
    AuditPolicy, ModuleInfo, OperationSpec, ParamIn, SchemaFn, inline_schema_of, schema_of,
};
use crate::authz::approvals::ApprovalKind;
use crate::authz::{Access, MATRIX};
use crate::error::{ErrorCode, Problem};
use crate::list::ListParams;

/// A webhook event the API delivers (OpenAPI 3.1 `webhooks`).
#[derive(Clone, Debug)]
pub struct WebhookSpec {
    /// Event name.
    pub name: &'static str,
    /// Summary.
    pub summary: &'static str,
    /// Description.
    pub description: &'static str,
    /// Payload schema.
    pub schema: SchemaFn,
    /// Example payload.
    pub example: Option<Value>,
}

/// Where the API is published (informational).
pub const API_BASE: &str = "/api/v1";

fn generator() -> SchemaGenerator {
    let mut settings = SchemaSettings::draft2020_12();
    settings.definitions_path = "/components/schemas".into();
    settings.meta_schema = None;
    settings.into_generator()
}

fn to_value(s: Schema) -> Value {
    s.to_value()
}

/// Expands an object schema's properties into parameters, in name order. The order must not
/// follow the map's own: serde_json keeps insertion (declaration) order when any crate of the
/// build turns on its `preserve_order` feature, and sorted order otherwise, so the published
/// contract would depend on what else is compiled with this crate.
fn expand_query(schema: Value, out: &mut Vec<Value>) {
    let required: Vec<String> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if let Some(Value::Object(props)) = schema.get("properties") {
        let mut props: Vec<(&String, &Value)> = props.iter().collect();
        props.sort_by(|a, b| a.0.cmp(b.0));
        for (name, prop) in props {
            let mut prop = prop.clone();
            let description = prop
                .as_object_mut()
                .and_then(|o| o.remove("description"))
                .unwrap_or(Value::String(String::new()));
            out.push(json!({
                "name": name,
                "in": "query",
                "required": required.contains(name),
                "description": description,
                "schema": prop,
            }));
        }
    }
}

fn access_text(access: &Access) -> String {
    match access {
        Access::Public => "Public: no credentials.".into(),
        Access::Authenticated => "Any authenticated person or API key.".into(),
        Access::Node => "Node credential (`rshn_…`) only.".into(),
        Access::FeedKey => "The key (`rshf_…`) of this feed only, as `Authorization: Bearer` or \
                            as the password of HTTP Basic authentication."
            .into(),
        Access::Lab => "The key of a lab worker (`rshl_…`) only.".into(),
        Access::Permission(p) | Access::AnyOf([p]) => {
            format!("Requires `{}` ({}).", p.as_str(), roles_text(*p))
        }
        Access::AnyOf(ps) => {
            let parts: Vec<String> = ps
                .iter()
                .map(|p| format!("`{}` ({})", p.as_str(), roles_text(*p)))
                .collect();
            format!(
                "Requires one of {}; refined by the request.",
                parts.join(", ")
            )
        }
    }
}

fn roles_text(p: crate::authz::Permission) -> String {
    MATRIX
        .iter()
        .filter(|(q, _)| *q == p)
        .flat_map(|(_, roles)| roles.iter())
        .map(|(r, m)| match m {
            crate::authz::Mode::Direct => r.as_str().to_owned(),
            crate::authz::Mode::NamedGrant => format!("{} with a named grant", r.as_str()),
            crate::authz::Mode::TwoPerson => format!("{} with a second approver", r.as_str()),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn status_text(status: u16) -> &'static str {
    match status {
        400 => "Bad request",
        401 => "Unauthenticated",
        403 => "Forbidden",
        404 => "Not found",
        405 => "Method not allowed",
        406 => "Not acceptable",
        409 => "Conflict",
        412 => "Precondition failed",
        413 => "Payload too large",
        414 => "URI too long",
        415 => "Unsupported media type",
        422 => "Unprocessable content",
        428 => "Precondition required",
        429 => "Too many requests",
        431 => "Request header fields too large",
        500 => "Internal error",
        501 => "Not implemented",
        503 => "Unavailable",
        _ => "Error",
    }
}

fn operation(op: &OperationSpec, g: &mut SchemaGenerator) -> Value {
    let mut params = Vec::new();
    for p in &op.params {
        let location = match p.location {
            ParamIn::Path => "path",
            ParamIn::Query => "query",
            ParamIn::Header => "header",
        };
        params.push(json!({
            "name": p.name,
            "in": location,
            "required": p.required,
            "description": p.description,
            "schema": to_value((p.schema)(g)),
        }));
    }
    if op.list.is_some() {
        expand_query(to_value(inline_schema_of::<ListParams>(g)), &mut params);
        if !op.export {
            params.retain(|p| p["name"] != "format");
        }
    }
    if let Some(q) = op.query {
        expand_query(to_value(q(g)), &mut params);
    }
    if op.if_match {
        params.push(json!({
            "name": "If-Match",
            "in": "header",
            "required": true,
            "description": "The ETag of the revision being changed (`*` for any).",
            "schema": {"type": "string"},
        }));
    }
    let mut o = Map::new();
    o.insert("operationId".into(), json!(op.id));
    o.insert("summary".into(), json!(op.summary));
    let mut description = String::new();
    if !op.description.is_empty() {
        description.push_str(op.description);
        description.push_str("\n\n");
    }
    description.push_str(&access_text(&op.access));
    if !op.implemented {
        description.push_str(&format!(
            "\n\nNot implemented yet: answers 501 `not_implemented` naming module `{}`.",
            op.module
        ));
    }
    o.insert("description".into(), json!(description));
    o.insert("tags".into(), json!([op.module]));
    if !params.is_empty() {
        o.insert("parameters".into(), Value::Array(params));
    }
    if let Some((media, schema, example)) = &op.body {
        let mut content = json!({"schema": to_value(schema(g))});
        if let Some(e) = example {
            content["example"] = e.clone();
        }
        o.insert(
            "requestBody".into(),
            json!({"required": true, "content": {*media: content}}),
        );
    }
    let mut responses = Map::new();
    for r in &op.responses {
        let mut resp = Map::new();
        resp.insert("description".into(), json!(r.description));
        if !r.content.is_empty() {
            let mut content = Map::new();
            for (media, schema) in &r.content {
                let mut m = Map::new();
                if let Some(s) = schema {
                    m.insert("schema".into(), to_value(s(g)));
                }
                if let Some(e) = &r.example
                    && *media == "application/json"
                {
                    m.insert("example".into(), e.clone());
                }
                content.insert((*media).into(), Value::Object(m));
            }
            resp.insert("content".into(), Value::Object(content));
        }
        if !r.headers.is_empty() {
            let mut headers = Map::new();
            for (name, d) in &r.headers {
                headers.insert(
                    (*name).into(),
                    json!({"description": d, "schema": {"type": "string"}}),
                );
            }
            resp.insert("headers".into(), Value::Object(headers));
        }
        responses.insert(r.status.to_string(), Value::Object(resp));
    }
    let mut by_status: BTreeMap<u16, Vec<ErrorCode>> = BTreeMap::new();
    for c in &op.errors {
        by_status.entry(c.status().as_u16()).or_default().push(*c);
    }
    let problem = schema_of::<Problem>(g);
    for (status, codes) in by_status {
        let list: Vec<String> = codes.iter().map(|c| format!("`{}`", c.as_str())).collect();
        let mut resp = json!({
            "description": format!("{}: {}.", status_text(status), list.join(", ")),
            "content": {"application/problem+json": {"schema": to_value(problem.clone())}},
        });
        if status == 429 || status == 503 {
            resp["headers"] = json!({"Retry-After": {
                "description": "Seconds to wait before retrying.",
                "schema": {"type": "integer"},
            }});
        }
        responses.insert(status.to_string(), resp);
    }
    o.insert("responses".into(), Value::Object(responses));
    let security = match op.access {
        Access::Public => json!([]),
        Access::Node => json!([{"nodeCredential": []}]),
        Access::FeedKey => json!([{"feedKey": []}, {"feedKeyBasic": []}]),
        Access::Lab => json!([{"labWorker": []}]),
        _ => json!([{"bearer": []}]),
    };
    o.insert("security".into(), security);
    let perms: Vec<&str> = op.access.permissions().iter().map(|p| p.as_str()).collect();
    o.insert(
        "x-rsh-access".into(),
        json!({"kind": op.access.kind_name(), "permissions": perms}),
    );
    o.insert("x-rsh-implemented".into(), json!(op.implemented));
    o.insert(
        "x-rsh-audit".into(),
        json!(match op.audit {
            AuditPolicy::None => "none",
            AuditPolicy::Write => "write",
            AuditPolicy::SensitiveRead => "sensitive_read",
        }),
    );
    let codes: Vec<&str> = op.errors.iter().map(|c| c.as_str()).collect();
    o.insert("x-rsh-error-codes".into(), json!(codes));
    if !op.events.is_empty() {
        let events: Map<String, Value> = op
            .events
            .iter()
            .map(|(name, schema)| ((*name).to_owned(), to_value(schema(g))))
            .collect();
        o.insert("x-rsh-stream-events".into(), Value::Object(events));
    }
    if op.list.is_some() {
        o.insert(
            "x-rsh-fields".into(),
            json!(format!("{API_BASE}/fields/{}", op.id)),
        );
    }
    if op.stream {
        o.insert("x-rsh-stream".into(), json!(true));
    }
    Value::Object(o)
}

/// Schema names the generator had to disambiguate because two different types declared the
/// same name. schemars keeps the first under `Name` and suffixes the next ones `Name2`, `Name3`…
/// in order, so a name counts as a clash when `Name` and every `Name2`…`Name{n-1}` exist too.
/// The builder refuses a contract with any.
pub fn schema_name_clashes(doc: &Value) -> Vec<String> {
    let Some(Value::Object(schemas)) = doc.pointer("/components/schemas") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for name in schemas.keys() {
        let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
        let Some(suffix) = name.get(base.len()..) else {
            continue;
        };
        if base.is_empty() || suffix.starts_with('0') {
            continue;
        }
        let Ok(n) = suffix.parse::<u32>() else {
            continue;
        };
        if n >= 2
            && schemas.contains_key(base)
            && (2..n).all(|k| schemas.contains_key(&format!("{base}{k}")))
        {
            out.push(format!("{base} ({name})"));
        }
    }
    out
}

/// The OpenAPI 3.1 document.
pub fn document(
    ops: &[Arc<OperationSpec>],
    modules: &[ModuleInfo],
    webhooks: &[WebhookSpec],
) -> Value {
    let mut g = generator();
    let mut paths: BTreeMap<&str, Map<String, Value>> = BTreeMap::new();
    for op in ops {
        let v = operation(op, &mut g);
        paths
            .entry(op.path)
            .or_default()
            .insert(op.method.as_str().to_ascii_lowercase(), v);
    }
    let mut hooks = Map::new();
    for w in webhooks {
        let mut content = json!({"schema": to_value((w.schema)(&mut g))});
        if let Some(e) = &w.example {
            content["example"] = e.clone();
        }
        hooks.insert(
            w.name.into(),
            json!({"post": {
                "operationId": format!("webhook_{}", w.name.replace('.', "_")),
                "summary": w.summary,
                "description": w.description,
                "tags": ["detection"],
                "parameters": [
                    {"name": "RSH-Webhook-Id", "in": "header", "required": true,
                     "description": "Subscription identifier.", "schema": {"type": "string"}},
                    {"name": "RSH-Delivery-Id", "in": "header", "required": true,
                     "description": "Delivery identifier (stable across retries; deduplicate on it).",
                     "schema": {"type": "string"}},
                    {"name": "RSH-Event", "in": "header", "required": true,
                     "description": "Event name.", "schema": {"type": "string"}},
                    {"name": "RSH-Timestamp", "in": "header", "required": true,
                     "description": "Unix seconds when the delivery was signed; reject old values.",
                     "schema": {"type": "string"}},
                    {"name": "RSH-Signature", "in": "header", "required": true,
                     "description": "`v1=` followed by the hex HMAC-SHA256, keyed with the \
                                     subscription secret, of `{RSH-Timestamp}.{raw body}`.",
                     "schema": {"type": "string", "pattern": "^v1=[0-9a-f]{64}$"}},
                ],
                "requestBody": {"required": true, "content": {"application/json": content}},
                "responses": {"2XX": {"description": "Accepted. Any other status is retried \
                                                       with exponential back-off."}},
            }}),
        );
    }
    let schemas = g.take_definitions(true);
    let tags: Vec<Value> = modules
        .iter()
        .map(|m| {
            json!({
                "name": m.name,
                "description": format!("**{}** — {}", m.title, m.description),
                "x-rsh-status": m.status.as_str(),
            })
        })
        .collect();
    // The permission each kind of two-person request needs, as the handlers check it.
    let approval_permissions: Map<String, Value> = ApprovalKind::ALL
        .iter()
        .map(|k| (k.as_str().to_owned(), json!(k.permission().as_str())))
        .collect();
    let matrix: Vec<Value> = MATRIX
        .iter()
        .map(|(p, roles)| {
            let r: Map<String, Value> = roles
                .iter()
                .map(|(r, m)| (r.as_str().to_owned(), json!(m.as_str())))
                .collect();
            json!({"permission": p.as_str(), "capability": p.describe(), "roles": r})
        })
        .collect();
    canonical(json!({
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {
            "title": "RSHoney control-plane API",
            "version": env!("CARGO_PKG_VERSION"),
            "summary": "The API behind the console, the command line, automation and node pull.",
            "description": format!(
                "Everything the console does goes through this API. Errors are RFC 9457 \
                 problem documents (`application/problem+json`) with a stable `code`.\n\n\
                 Authentication: `Authorization: Bearer` with an access token of the \
                 configured OpenID Connect issuer, an API key (`rshk_…`), or, on node routes, \
                 a node credential (`rshn_…`). Authorisation follows the role matrix in \
                 `x-rsh-role-matrix`; each operation names its permission in `x-rsh-access`.\n\n\
                 Editable resources carry an `ETag`; changes require `If-Match`.\n\n{}",
                crate::list::filter::GRAMMAR
            ),
            "license": {"name": "Proprietary", "identifier": "LicenseRef-Proprietary"},
        },
        "servers": [{"url": "/", "description": "This control plane."}],
        "tags": tags,
        "paths": paths,
        "webhooks": hooks,
        "components": {
            "schemas": schemas,
            "securitySchemes": {
                "bearer": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "An access token of the configured OpenID Connect issuer \
                                    (see `GET /api/v1/auth/config`), or an API key `rshk_…`.",
                },
                "nodeCredential": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "A node credential `rshn_…` issued to a sensor or farm node.",
                },
                "feedKey": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "A feed key `rshf_…` (`createFeedKey`): reads the list of \
                                    its feed and nothing else.",
                },
                "feedKeyBasic": {
                    "type": "http",
                    "scheme": "basic",
                    "description": "The same feed key as the password; the user name is ignored.",
                },
                "labWorker": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "A lab worker key `rshl_…` (`createLabWorker`): takes lab \
                                    jobs and reports their results, nothing else.",
                },
            },
        },
        "x-rsh-role-matrix": matrix,
        "x-rsh-approval-permissions": approval_permissions,
    }))
}

/// `v` with the keys of every object in sorted order, whatever the map implementation: the
/// document served and read in process then iterates as the committed file reads, in every
/// build (serde_json's `preserve_order`, when another crate of the build enables it, would
/// otherwise keep insertion order). The document's depth is fixed by the code, not by input.
fn canonical(v: Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut entries: Vec<(String, Value)> = m.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(
                entries
                    .into_iter()
                    .map(|(k, v)| (k, canonical(v)))
                    .collect(),
            )
        }
        Value::Array(a) => Value::Array(a.into_iter().map(canonical).collect()),
        other => other,
    }
}

/// A value whose objects serialise with sorted keys, whatever the map implementation.
pub struct Sorted<'a>(pub &'a Value);

impl Serialize for Sorted<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self.0 {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                let mut map = s.serialize_map(Some(keys.len()))?;
                for k in keys {
                    if let Some(v) = m.get(k) {
                        map.serialize_entry(k, &Sorted(v))?;
                    }
                }
                map.end()
            }
            Value::Array(a) => {
                let mut seq = s.serialize_seq(Some(a.len()))?;
                for v in a {
                    seq.serialize_element(&Sorted(v))?;
                }
                seq.end()
            }
            other => other.serialize(s),
        }
    }
}

/// The document as committed: pretty JSON with sorted keys and a final newline.
pub fn render(doc: &Value) -> String {
    let mut s = serde_json::to_string_pretty(&Sorted(doc)).unwrap_or_default();
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    mod first {
        /// One type.
        #[derive(schemars::JsonSchema)]
        #[allow(dead_code)]
        pub struct Thing {
            pub x: u8,
        }
    }
    mod second {
        /// Another type under the same name.
        #[derive(schemars::JsonSchema)]
        #[allow(dead_code)]
        pub struct Thing {
            pub y: String,
        }
    }

    #[test]
    fn same_name_different_types_is_a_clash() {
        let mut g = generator();
        g.subschema_for::<first::Thing>();
        g.subschema_for::<second::Thing>();
        g.subschema_for::<first::Thing>();
        let defs: Map<String, Value> = g.take_definitions(true);
        let doc = json!({"components": {"schemas": defs}});
        assert_eq!(schema_name_clashes(&doc), ["Thing (Thing2)"]);
        // Digits that are part of a name are not a clash.
        let doc =
            json!({"components": {"schemas": {"Sha": {}, "Sha256": {}, "Md": {}, "Md5": {}}}});
        assert!(schema_name_clashes(&doc).is_empty());
        let doc = json!({"components": {"schemas": {"Page": {}, "Page2": {}, "Page3": {}}}});
        assert_eq!(schema_name_clashes(&doc).len(), 2);
    }
}
