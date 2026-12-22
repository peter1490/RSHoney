//! The uniform error model: RFC 9457 problem documents with a stable machine code.
//!
//! Every error response of the API is `application/problem+json` with a [`Problem`] body. The
//! `code` is stable and documented ([`ErrorCode`]); `title` is fixed per code; `detail` is a
//! curated sentence written by this crate, never an internal message, a stack trace, a
//! backend error text or an echo of raw input. `request_id` ties the response to the access log
//! and the audit log.

use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use schemars::JsonSchema;
use serde::Serialize;

use crate::authz::Permission;
use crate::inventory::Capability;
use crate::macros::api_enum;

tokio::task_local! {
    /// Request identifier of the request being served (set by the request-id middleware).
    pub static REQUEST_ID: String;
    /// Set while a request of a partner-facing route is served: its problem documents do not
    /// name the product (set by the request-id middleware).
    pub static NEUTRAL_PROBLEM: bool;
}

fn neutral_problem() -> bool {
    NEUTRAL_PROBLEM.try_with(|n| *n).unwrap_or(false)
}

/// The current request identifier, if called inside a request.
pub fn current_request_id() -> Option<String> {
    REQUEST_ID.try_with(Clone::clone).ok()
}

api_enum! {
    /// Stable machine-readable error code of a problem document.
    pub enum ErrorCode {
        /// The request is malformed.
        BadRequest => "bad_request",
        /// The body is not syntactically valid JSON.
        InvalidJson => "invalid_json",
        /// The body or a parameter does not match the schema.
        ValidationFailed => "validation_failed",
        /// The change breaks a rule of the platform (fleet validation, expiry limits…).
        PolicyViolation => "policy_violation",
        /// A path, query or header parameter is invalid.
        InvalidParameter => "invalid_parameter",
        /// The filter expression (`q`) does not parse or names an unknown field.
        InvalidFilter => "invalid_filter",
        /// The sort expression names an unknown or unsortable field.
        InvalidSort => "invalid_sort",
        /// The pagination cursor is malformed or belongs to another query.
        InvalidCursor => "invalid_cursor",
        /// The time range is inverted or too long.
        InvalidTimeRange => "invalid_time_range",
        /// The body media type is not accepted.
        UnsupportedMediaType => "unsupported_media_type",
        /// The body exceeds the size limit.
        PayloadTooLarge => "payload_too_large",
        /// The request headers exceed the size limit.
        HeadersTooLarge => "headers_too_large",
        /// The request URI exceeds the length limit.
        UriTooLong => "uri_too_long",
        /// No credentials were presented.
        Unauthenticated => "unauthenticated",
        /// The credentials are invalid.
        InvalidToken => "invalid_token",
        /// The access token has expired.
        TokenExpired => "token_expired",
        /// The principal lacks the permission the route requires.
        Forbidden => "forbidden",
        /// The capability needs an active named grant.
        GrantRequired => "grant_required",
        /// A requester cannot approve their own request.
        SelfApprovalForbidden => "self_approval_forbidden",
        /// Only a person (not an API key or a node) may do this.
        HumanRequired => "human_required",
        /// Only the owner of the object may do this.
        NotOwner => "not_owner",
        /// No such object or route.
        NotFound => "not_found",
        /// The route does not accept this method.
        MethodNotAllowed => "method_not_allowed",
        /// No acceptable representation.
        NotAcceptable => "not_acceptable",
        /// The request conflicts with the current state.
        Conflict => "conflict",
        /// An object with this identity already exists.
        AlreadyExists => "already_exists",
        /// The object is still referenced.
        InUse => "in_use",
        /// The change needs a two-person approval; submit an approval request instead.
        ApprovalRequired => "approval_required",
        /// The approval request is not pending.
        ApprovalNotPending => "approval_not_pending",
        /// The approval request is not approved yet.
        ApprovalNotApproved => "approval_not_approved",
        /// The approval request has expired.
        ApprovalExpired => "approval_expired",
        /// The approval request was already executed.
        ApprovalAlreadyExecuted => "approval_already_executed",
        /// The object changed since the approval was requested.
        ApprovalStale => "approval_stale",
        /// `If-Match` does not match the current entity tag.
        PreconditionFailed => "precondition_failed",
        /// The route requires `If-Match`.
        PreconditionRequired => "precondition_required",
        /// Too many requests; retry later.
        RateLimited => "rate_limited",
        /// Too many open streams for this principal or server.
        TooManyStreams => "too_many_streams",
        /// Unexpected server error (details are in the server log under the request id).
        Internal => "internal",
        /// A state-changing route returned without writing its audit record.
        AuditMissing => "audit_missing",
        /// The operation is part of the contract but its module is not implemented yet.
        NotImplemented => "not_implemented",
        /// The server has nothing configured that could do this; nothing was done.
        NotConfigured => "not_configured",
        /// A backend the operation needs is unavailable.
        Unavailable => "unavailable",
        /// The audit log cannot be written, so the action was not performed.
        AuditUnavailable => "audit_unavailable",
        /// The server is at its concurrency limit.
        Overloaded => "overloaded",
        /// The request took longer than the time limit.
        Timeout => "timeout",
    }
}

impl ErrorCode {
    /// HTTP status of the code.
    pub fn status(self) -> StatusCode {
        use ErrorCode as C;
        match self {
            C::BadRequest
            | C::InvalidJson
            | C::InvalidParameter
            | C::InvalidFilter
            | C::InvalidSort
            | C::InvalidCursor
            | C::InvalidTimeRange => StatusCode::BAD_REQUEST,
            C::ValidationFailed | C::PolicyViolation => StatusCode::UNPROCESSABLE_ENTITY,
            C::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            C::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            C::HeadersTooLarge => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            C::UriTooLong => StatusCode::URI_TOO_LONG,
            C::Unauthenticated | C::InvalidToken | C::TokenExpired => StatusCode::UNAUTHORIZED,
            C::Forbidden
            | C::GrantRequired
            | C::SelfApprovalForbidden
            | C::HumanRequired
            | C::NotOwner => StatusCode::FORBIDDEN,
            C::NotFound => StatusCode::NOT_FOUND,
            C::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            C::NotAcceptable => StatusCode::NOT_ACCEPTABLE,
            C::Conflict
            | C::AlreadyExists
            | C::InUse
            | C::ApprovalRequired
            | C::ApprovalNotPending
            | C::ApprovalNotApproved
            | C::ApprovalExpired
            | C::ApprovalAlreadyExecuted
            | C::ApprovalStale => StatusCode::CONFLICT,
            C::PreconditionFailed => StatusCode::PRECONDITION_FAILED,
            C::PreconditionRequired => StatusCode::PRECONDITION_REQUIRED,
            C::RateLimited | C::TooManyStreams => StatusCode::TOO_MANY_REQUESTS,
            C::Internal | C::AuditMissing => StatusCode::INTERNAL_SERVER_ERROR,
            C::NotImplemented | C::NotConfigured => StatusCode::NOT_IMPLEMENTED,
            C::Unavailable | C::AuditUnavailable | C::Overloaded | C::Timeout => {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }
    }

    /// Fixed human title of the code.
    pub fn title(self) -> &'static str {
        self.describe()
    }

    /// `type` URI of the problem.
    pub fn type_uri(self) -> String {
        format!("urn:rshoney:problem:{}", self.as_str())
    }
}

api_enum! {
    /// Where an invalid value was found.
    pub enum Location {
        /// Request body.
        Body => "body",
        /// Query string.
        Query => "query",
        /// Path parameter.
        Path => "path",
        /// Header.
        Header => "header",
    }
}

/// One invalid value.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct FieldProblem {
    /// Where.
    pub location: Location,
    /// Parameter name or JSON path (`spec.addresses[2]`).
    pub field: String,
    /// What is wrong.
    pub message: String,
    /// Start offset in characters, for filter expressions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<u32>,
    /// End offset in characters, for filter expressions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<u32>,
}

impl FieldProblem {
    /// A problem without offsets.
    pub fn new(location: Location, field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            location,
            field: clip(&field.into(), 200),
            message: clip(&message.into(), 500),
            start: None,
            end: None,
        }
    }
}

/// An RFC 9457 problem document.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[schemars(example = example_problem())]
pub struct Problem {
    /// `urn:rshoney:problem:<code>`; `about:blank` on the routes feed consumers use
    /// (`/api/v1/feeds/{id}/list` and `/taxii2/`), where `code` still says what happened.
    #[serde(rename = "type")]
    pub type_uri: String,
    /// Fixed title of the code.
    pub title: String,
    /// HTTP status.
    pub status: u16,
    /// Stable machine code.
    pub code: ErrorCode,
    /// Curated explanation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Request identifier (also in `X-Request-Id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Invalid values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<FieldProblem>,
    /// Module that owns a not-implemented operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// What this server has not configured (`not_configured`), such as `backups`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    /// Permission the route requires (403).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_permission: Option<Permission>,
    /// Approval request to use or that was used (two-person flow).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    /// Seconds to wait before retrying (429, 503).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
}

fn example_problem() -> Problem {
    Problem {
        type_uri: ErrorCode::Forbidden.type_uri(),
        title: ErrorCode::Forbidden.title().to_owned(),
        status: 403,
        code: ErrorCode::Forbidden,
        detail: Some("this route requires `decoys.deploy_internal`".into()),
        request_id: Some("req_01kc2v4m5d8y7q3w9e6r2t1y0u".into()),
        errors: Vec::new(),
        module: None,
        capability: None,
        required_permission: Some(Permission::DeployInternal),
        approval_id: None,
        retry_after_seconds: None,
    }
}

/// An API error, rendered as a [`Problem`].
#[derive(Clone, Debug)]
pub struct ApiError {
    /// Code.
    pub code: ErrorCode,
    // Boxed so that `Result<T, ApiError>` stays small on the success path.
    x: Box<Extra>,
}

#[derive(Clone, Debug, Default)]
struct Extra {
    detail: Option<String>,
    errors: Vec<FieldProblem>,
    module: Option<String>,
    capability: Option<&'static str>,
    permission: Option<Permission>,
    approval_id: Option<String>,
    retry_after: Option<u64>,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl ApiError {
    /// An error with `code` and no detail.
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            x: Box::default(),
        }
    }

    /// 501 `not_configured` for a capability without an adapter.
    pub fn not_configured(capability: Capability) -> Self {
        let mut e = Self::new(ErrorCode::NotConfigured).detail(capability.detail);
        e.x.capability = Some(capability.name);
        e
    }

    /// 403 for a missing permission.
    pub fn forbidden(permission: Permission) -> Self {
        Self::new(ErrorCode::Forbidden)
            .detail(format!("this route requires `{permission}`"))
            .permission(permission)
    }

    /// 404.
    pub fn not_found(what: &str) -> Self {
        Self::new(ErrorCode::NotFound).detail(format!("no such {what}"))
    }

    /// 500 without detail (the cause goes to the log under the request id).
    pub fn internal() -> Self {
        Self::new(ErrorCode::Internal)
    }

    /// 503 for a backend failure.
    pub fn unavailable() -> Self {
        Self::new(ErrorCode::Unavailable).retry_after(5)
    }

    /// 422 with one field problem in the body.
    pub fn invalid_field(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ValidationFailed).field(FieldProblem::new(
            Location::Body,
            field,
            message,
        ))
    }

    /// 400 for a query or path parameter.
    pub fn invalid_param(location: Location, field: &str, message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidParameter).field(FieldProblem::new(location, field, message))
    }

    /// Sets the curated detail.
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.x.detail = Some(clip(&detail.into(), 1000));
        self
    }

    /// Adds a field problem.
    pub fn field(mut self, problem: FieldProblem) -> Self {
        if self.x.errors.len() < 100 {
            self.x.errors.push(problem);
        }
        self
    }

    /// Adds field problems.
    pub fn fields(mut self, problems: impl IntoIterator<Item = FieldProblem>) -> Self {
        for p in problems {
            self = self.field(p);
        }
        self
    }

    /// Names the module of a not-implemented operation.
    pub fn module(mut self, module: &str) -> Self {
        self.x.module = Some(module.to_owned());
        self
    }

    /// Names the required permission.
    pub fn permission(mut self, permission: Permission) -> Self {
        self.x.permission = Some(permission);
        self
    }

    /// Names an approval request.
    pub fn approval(mut self, id: impl ToString) -> Self {
        self.x.approval_id = Some(id.to_string());
        self
    }

    /// Sets `Retry-After`.
    pub fn retry_after(mut self, seconds: u64) -> Self {
        self.x.retry_after = Some(seconds);
        self
    }

    /// Adds a response header (`WWW-Authenticate`).
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.x.headers.push((name, value));
        self
    }

    /// HTTP status.
    pub fn status(&self) -> StatusCode {
        self.code.status()
    }

    /// The problem document.
    pub fn problem(&self) -> Problem {
        Problem {
            type_uri: if neutral_problem() {
                "about:blank".to_owned()
            } else {
                self.code.type_uri()
            },
            title: self.code.title().to_owned(),
            status: self.code.status().as_u16(),
            code: self.code,
            detail: self.x.detail.clone(),
            request_id: current_request_id(),
            errors: self.x.errors.clone(),
            module: self.x.module.clone(),
            capability: self.x.capability.map(str::to_owned),
            required_permission: self.x.permission,
            approval_id: self.x.approval_id.clone(),
            retry_after_seconds: self.x.retry_after,
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code)?;
        if let Some(d) = &self.x.detail {
            write!(f, ": {d}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let problem = self.problem();
        let body = serde_json::to_vec(&problem).unwrap_or_else(|_| b"{}".to_vec());
        let mut response = (self.code.status(), body).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if let Some(s) = self.x.retry_after
            && let Ok(v) = HeaderValue::from_str(&s.to_string())
        {
            headers.insert(header::RETRY_AFTER, v);
        }
        for (k, v) in self.x.headers {
            headers.insert(k, v);
        }
        response.extensions_mut().insert(self.code);
        response
    }
}

/// Truncates to `max` characters and replaces control characters, for anything derived from
/// input that ends up in a message.
pub fn clip(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .take(max)
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect();
    if s.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_has_a_status_and_title() {
        for c in ErrorCode::ALL {
            assert!(c.status().as_u16() >= 400, "{c}");
            assert!(!c.title().is_empty(), "{c}");
        }
    }

    #[test]
    fn clip_removes_controls() {
        assert_eq!(clip("a\u{0}b", 10), "a\u{FFFD}b");
        assert_eq!(clip("abcdef", 3), "abc…");
    }
}
