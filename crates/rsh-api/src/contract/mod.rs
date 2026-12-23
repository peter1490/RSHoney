//! The operation registry: one [`OperationSpec`] per route, which is both what the router
//! serves and what the OpenAPI 3.1 contract describes. A route cannot exist without a spec, and
//! a spec cannot exist without an [`Access`] rule: [`Op`]'s constructors take it.

pub mod openapi;

use std::collections::BTreeSet;

use http::Method;
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde_json::Value;

use crate::authz::Access;
use crate::error::ErrorCode;
use crate::list::ListSpec;

/// Produces the schema of a type (registering its definitions in the generator).
pub type SchemaFn = fn(&mut SchemaGenerator) -> Schema;

/// A `$ref` (or inline schema) for `T`.
pub fn schema_of<T: JsonSchema>(g: &mut SchemaGenerator) -> Schema {
    g.subschema_for::<T>()
}

/// The inline object schema of `T` (used to expand query-parameter structs).
pub fn inline_schema_of<T: JsonSchema>(g: &mut SchemaGenerator) -> Schema {
    T::json_schema(g)
}

/// A documented module (docs/05 §2).
#[derive(Clone, Copy, Debug)]
pub struct ModuleInfo {
    /// Stable name (`fleet`, `sessions`…), the tag of its operations.
    pub name: &'static str,
    /// Title.
    pub title: &'static str,
    /// What it covers.
    pub description: &'static str,
    /// Whether every operation is implemented (`complete`), some (`partial`) or none (`contract`).
    pub status: ModuleStatus,
}

/// Implementation status of a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleStatus {
    /// All operations implemented.
    Complete,
    /// Some operations answer 501.
    Partial,
    /// Contract only: every operation answers 501.
    Contract,
    /// Framework routes (health, contract, identity).
    Framework,
}

impl ModuleStatus {
    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            ModuleStatus::Complete => "complete",
            ModuleStatus::Partial => "partial",
            ModuleStatus::Contract => "contract",
            ModuleStatus::Framework => "framework",
        }
    }
}

/// Where a parameter goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamIn {
    /// Path segment.
    Path,
    /// Query string.
    Query,
    /// Header.
    Header,
}

/// A documented parameter.
#[derive(Clone, Debug)]
pub struct ParamSpec {
    /// Name.
    pub name: &'static str,
    /// Location.
    pub location: ParamIn,
    /// Required.
    pub required: bool,
    /// Description.
    pub description: &'static str,
    /// Schema.
    pub schema: SchemaFn,
}

/// What a route audits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditPolicy {
    /// Nothing (reads of non-sensitive data, health, node pulls).
    None,
    /// A state change: the handler must audit before committing.
    Write,
    /// A read of sensitive data: the handler must audit before returning it.
    SensitiveRead,
}

/// A documented response.
#[derive(Clone, Debug)]
pub struct ResponseSpec {
    /// Status.
    pub status: u16,
    /// Description.
    pub description: &'static str,
    /// Media types and schemas (`None` for opaque bodies).
    pub content: Vec<(&'static str, Option<SchemaFn>)>,
    /// Response headers (name, description).
    pub headers: Vec<(&'static str, &'static str)>,
    /// Example body.
    pub example: Option<Value>,
}

/// One operation of the API.
#[derive(Clone, Debug)]
pub struct OperationSpec {
    /// Stable operation id (`listDecoys`).
    pub id: &'static str,
    /// Module name.
    pub module: &'static str,
    /// Method.
    pub method: Method,
    /// Path template (`/api/v1/decoys/{id}`).
    pub path: &'static str,
    /// One-line summary.
    pub summary: &'static str,
    /// Longer description.
    pub description: &'static str,
    /// Access rule.
    pub access: Access,
    /// Implemented (otherwise answers 501).
    pub implemented: bool,
    /// Audit policy.
    pub audit: AuditPolicy,
    /// Parameters.
    pub params: Vec<ParamSpec>,
    /// A struct whose fields are query parameters.
    pub query: Option<SchemaFn>,
    /// List endpoint (filter, sort, cursor, export).
    pub list: Option<ListSpec>,
    /// Request body (media type, schema, example).
    pub body: Option<(&'static str, SchemaFn, Option<Value>)>,
    /// Success responses.
    pub responses: Vec<ResponseSpec>,
    /// Problem codes this operation may return.
    pub errors: BTreeSet<ErrorCode>,
    /// Requires `If-Match`.
    pub if_match: bool,
    /// Lists: whether `format=csv|jsonl` exports are offered (default yes).
    pub export: bool,
    /// Whether `not_found` is declared for an operation with path parameters (default yes;
    /// off for operations that answer an empty result instead).
    pub not_found: bool,
    /// Streams: the named events and the schema of each one's data
    /// (`x-rsh-stream-events`).
    pub events: Vec<(&'static str, SchemaFn)>,
    /// Long-lived response (server-sent events): no request timeout, no concurrency slot.
    pub stream: bool,
    /// The caller's requests to it are counted apart from its other requests.
    pub own_rate_limit: bool,
    /// The handler may answer a success without an audit record, for a request that changes
    /// nothing a record is for.
    pub may_record_nothing: bool,
    /// Refused calls are recorded once a minute for a caller; the others are counted.
    pub counts_refusals: bool,
}

/// Builder of an [`OperationSpec`].
#[must_use]
pub struct Op(pub(crate) OperationSpec);

const JSON: &str = "application/json";

impl Op {
    fn new(method: Method, path: &'static str, id: &'static str, access: Access) -> Self {
        let audit = if method == Method::GET || method == Method::HEAD {
            AuditPolicy::None
        } else {
            AuditPolicy::Write
        };
        Op(OperationSpec {
            id,
            module: "",
            method,
            path,
            summary: "",
            description: "",
            access,
            implemented: true,
            audit,
            params: Vec::new(),
            query: None,
            list: None,
            body: None,
            responses: Vec::new(),
            errors: BTreeSet::new(),
            if_match: false,
            export: true,
            not_found: true,
            events: Vec::new(),
            stream: false,
            own_rate_limit: false,
            may_record_nothing: false,
            counts_refusals: false,
        })
    }

    /// `GET path`.
    pub fn get(path: &'static str, id: &'static str, access: Access) -> Self {
        Self::new(Method::GET, path, id, access)
    }
    /// `POST path`.
    pub fn post(path: &'static str, id: &'static str, access: Access) -> Self {
        Self::new(Method::POST, path, id, access)
    }
    /// `PUT path`.
    pub fn put(path: &'static str, id: &'static str, access: Access) -> Self {
        Self::new(Method::PUT, path, id, access)
    }
    /// `PATCH path`.
    pub fn patch(path: &'static str, id: &'static str, access: Access) -> Self {
        Self::new(Method::PATCH, path, id, access)
    }
    /// `DELETE path`.
    pub fn delete(path: &'static str, id: &'static str, access: Access) -> Self {
        Self::new(Method::DELETE, path, id, access)
    }

    /// Summary.
    pub fn summary(mut self, s: &'static str) -> Self {
        self.0.summary = s;
        self
    }
    /// Description.
    pub fn describe(mut self, s: &'static str) -> Self {
        self.0.description = s;
        self
    }
    /// A path parameter of type `T`.
    pub fn path_param<T: JsonSchema>(
        mut self,
        name: &'static str,
        description: &'static str,
    ) -> Self {
        self.0.params.push(ParamSpec {
            name,
            location: ParamIn::Path,
            required: true,
            description,
            schema: schema_of::<T>,
        });
        self.0.errors.insert(ErrorCode::InvalidParameter);
        self
    }
    /// A header parameter.
    pub fn header_param<T: JsonSchema>(
        mut self,
        name: &'static str,
        required: bool,
        description: &'static str,
    ) -> Self {
        self.0.params.push(ParamSpec {
            name,
            location: ParamIn::Header,
            required,
            description,
            schema: schema_of::<T>,
        });
        self
    }
    /// Query parameters: the fields of `T`.
    pub fn query<T: JsonSchema>(mut self) -> Self {
        self.0.query = Some(inline_schema_of::<T>);
        self.0.errors.insert(ErrorCode::InvalidParameter);
        self
    }
    /// A list endpoint returning `Page<T>`, with filter, sort, cursor and export; `E` holds its
    /// extra query parameters.
    pub fn list<T: JsonSchema, E: JsonSchema>(mut self, spec: ListSpec) -> Self {
        self.0.list = Some(spec);
        self.0.query = Some(inline_schema_of::<E>);
        self.0.responses.push(ResponseSpec {
            status: 200,
            description: "A page of results (`format=json`), or every matching row streamed as \
                          CSV (`format=csv`) or JSON lines (`format=jsonl`).",
            content: vec![
                (JSON, Some(schema_of::<crate::list::Page<T>>)),
                ("text/csv", None),
                ("application/x-ndjson", Some(schema_of::<T>)),
            ],
            headers: vec![(
                "x-export-row-limit",
                "On exports: the most rows the export returns.",
            )],
            example: None,
        });
        for c in [
            ErrorCode::InvalidParameter,
            ErrorCode::InvalidFilter,
            ErrorCode::InvalidSort,
            ErrorCode::InvalidCursor,
            ErrorCode::InvalidTimeRange,
        ] {
            self.0.errors.insert(c);
        }
        self
    }
    /// A JSON body of type `T`.
    pub fn body<T: JsonSchema>(mut self) -> Self {
        self.0.body = Some((JSON, schema_of::<T>, None));
        for c in [
            ErrorCode::InvalidJson,
            ErrorCode::ValidationFailed,
            ErrorCode::UnsupportedMediaType,
            ErrorCode::PayloadTooLarge,
        ] {
            self.0.errors.insert(c);
        }
        self
    }
    /// A body of another media type, described by `T`'s schema (the handler reads the bytes).
    pub fn body_media<T: JsonSchema>(mut self, media: &'static str) -> Self {
        self.0.body = Some((media, schema_of::<T>, None));
        for c in [ErrorCode::UnsupportedMediaType, ErrorCode::PayloadTooLarge] {
            self.0.errors.insert(c);
        }
        self
    }
    /// An example of the request body.
    pub fn body_example(mut self, example: Value) -> Self {
        if let Some(b) = &mut self.0.body {
            b.2 = Some(example);
        }
        self
    }
    /// A JSON response of type `T`.
    pub fn ok<T: JsonSchema>(mut self, status: u16, description: &'static str) -> Self {
        self.0.responses.push(ResponseSpec {
            status,
            description,
            content: vec![(JSON, Some(schema_of::<T>))],
            headers: Vec::new(),
            example: None,
        });
        self
    }
    /// A response with another media type.
    pub fn ok_media(
        mut self,
        status: u16,
        media: &'static str,
        schema: Option<SchemaFn>,
        description: &'static str,
    ) -> Self {
        self.0.responses.push(ResponseSpec {
            status,
            description,
            content: vec![(media, schema)],
            headers: Vec::new(),
            example: None,
        });
        self
    }
    /// `204 No Content`.
    pub fn no_content(self, description: &'static str) -> Self {
        self.empty(204, description)
    }
    /// A response without body.
    pub fn empty(mut self, status: u16, description: &'static str) -> Self {
        self.0.responses.push(ResponseSpec {
            status,
            description,
            content: Vec::new(),
            headers: Vec::new(),
            example: None,
        });
        self
    }
    /// An example for the last response.
    pub fn example(mut self, example: Value) -> Self {
        if let Some(r) = self.0.responses.last_mut() {
            r.example = Some(example);
        }
        self
    }
    /// Adds a header to the last response.
    pub fn response_header(mut self, name: &'static str, description: &'static str) -> Self {
        if let Some(r) = self.0.responses.last_mut() {
            r.headers.push((name, description));
        }
        self
    }
    /// The last response carries an `ETag`.
    pub fn etag(self) -> Self {
        self.response_header(
            "ETag",
            "Entity tag of the returned revision; send it in If-Match.",
        )
    }
    /// Requires `If-Match` (optimistic concurrency).
    pub fn if_match(mut self) -> Self {
        self.0.if_match = true;
        self.0.errors.insert(ErrorCode::PreconditionFailed);
        self.0.errors.insert(ErrorCode::PreconditionRequired);
        self
    }
    /// Documents an error code.
    pub fn error(mut self, code: ErrorCode) -> Self {
        self.0.errors.insert(code);
        self
    }
    /// Documents error codes.
    pub fn errors(mut self, codes: &[ErrorCode]) -> Self {
        self.0.errors.extend(codes.iter().copied());
        self
    }
    /// The route reads sensitive data: the handler audits each access.
    pub fn audit_read(mut self) -> Self {
        self.0.audit = AuditPolicy::SensitiveRead;
        self
    }
    /// Counts the caller's requests to this route apart from its other requests, so that
    /// neither starves the other.
    pub fn own_rate_limit(mut self) -> Self {
        self.0.own_rate_limit = true;
        self
    }
    /// The route is audited, but a call of it may change nothing to record: the handler says
    /// so with [`crate::app::Ctx::nothing_to_audit`], which only such a route may.
    pub fn may_record_nothing(mut self) -> Self {
        self.0.may_record_nothing = true;
        self
    }
    /// A caller that is refused over and over (a node sending what is not accepted) gets one
    /// audit record a minute, which counts the refusals before it.
    pub fn counts_refusals(mut self) -> Self {
        self.0.counts_refusals = true;
        self
    }
    /// The route changes nothing worth auditing (node pulls, previews, validation).
    pub fn no_audit(mut self) -> Self {
        self.0.audit = AuditPolicy::None;
        self
    }
    /// Long-lived streaming response.
    pub fn stream(mut self) -> Self {
        self.0.stream = true;
        self.0.errors.insert(ErrorCode::TooManyStreams);
        self
    }
    /// A list without exports: no `format` parameter, JSON pages only (`format=csv|jsonl`
    /// are refused).
    pub fn no_export(mut self) -> Self {
        self.0.export = false;
        if self.0.list.is_some()
            && let Some(r) = self.0.responses.iter_mut().find(|r| r.status == 200)
        {
            r.description = "A page of results.";
            r.content.retain(|(media, _)| *media == JSON);
            r.headers.clear();
        }
        self
    }
    /// A server-sent event named `name` whose data is a `T` (streams).
    pub fn event<T: JsonSchema>(mut self, name: &'static str) -> Self {
        self.0.events.push((name, schema_of::<T>));
        self
    }
    /// Path parameters that never answer `not_found` (an unknown value gives an empty result).
    pub fn no_not_found(mut self) -> Self {
        self.0.not_found = false;
        self
    }
    /// Contract only: answers 501.
    pub fn not_implemented(mut self) -> Self {
        self.0.implemented = false;
        self
    }

    /// Finishes the spec for `module`, adding the errors every operation can return.
    pub(crate) fn finish(mut self, module: &'static str) -> OperationSpec {
        let s = &mut self.0;
        s.module = module;
        let mut always = vec![
            ErrorCode::Internal,
            ErrorCode::Unavailable,
            ErrorCode::Overloaded,
        ];
        always.extend([ErrorCode::Timeout, ErrorCode::RateLimited]);
        // Refused at the edge, before routing, whatever the operation.
        always.extend([ErrorCode::UriTooLong, ErrorCode::HeadersTooLarge]);
        if !matches!(s.access, Access::Public) {
            always.extend([
                ErrorCode::Unauthenticated,
                ErrorCode::InvalidToken,
                ErrorCode::TokenExpired,
            ]);
            always.push(ErrorCode::Forbidden);
        }
        if matches!(s.access, Access::Permission(p) if crate::authz::needs_grant_somewhere(p)) {
            always.push(ErrorCode::GrantRequired);
        }
        if s.audit != AuditPolicy::None
            || !matches!(s.access, Access::Public | Access::Node | Access::FeedKey)
        {
            always.push(ErrorCode::AuditUnavailable);
        }
        if s.audit != AuditPolicy::None {
            always.push(ErrorCode::AuditMissing);
        }
        if s.not_found && s.params.iter().any(|p| p.location == ParamIn::Path) {
            always.push(ErrorCode::NotFound);
        }
        if !s.implemented {
            always.push(ErrorCode::NotImplemented);
        }
        s.errors.extend(always);
        self.0
    }
}
