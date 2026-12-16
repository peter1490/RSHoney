//! RFC 9457 problem documents from the API, parsed leniently: any field may be missing,
//! mistyped or hostile. Strings are bounded; nothing here panics on any input.

use serde::Serialize;
use serde_json::Value;

/// Longest string kept from a problem document, in characters.
const MAX_TEXT: usize = 2000;
/// Most field problems kept.
const MAX_FIELD_ERRORS: usize = 100;

/// A problem document the API answered with.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Problem {
    /// HTTP status of the response (not the document's own `status`).
    pub status: u16,
    /// Stable machine code (`forbidden`, `approval_required`…).
    pub code: String,
    /// Fixed title of the code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Curated explanation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Request identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Approval request to use or that was used (two-person flow).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    /// Permission the route requires.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_permission: Option<String>,
    /// Seconds to wait before retrying.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    /// Module of a not-implemented operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Invalid values.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<FieldError>,
}

/// One invalid value named by a problem document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FieldError {
    /// Where (`body`, `query`, `path`, `header`).
    pub location: String,
    /// Parameter name or JSON path.
    pub field: String,
    /// What is wrong.
    pub message: String,
    /// Start offset in a filter expression.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<u64>,
    /// End offset in a filter expression.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<u64>,
}

fn text(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(|s| s.chars().take(MAX_TEXT).collect())
}

impl Problem {
    /// Parses a problem document from an error response. Returns `None` when the body is not a
    /// JSON object with a string `code` (any JSON media type is accepted; the API uses
    /// `application/problem+json`).
    pub fn parse(status: u16, content_type: Option<&str>, body: &[u8]) -> Option<Problem> {
        let json_type = content_type.is_some_and(|ct| {
            let ct = ct.to_ascii_lowercase();
            let base = ct.split(';').next().unwrap_or("").trim().to_owned();
            base == "application/json" || base.ends_with("+json")
        });
        if !json_type {
            return None;
        }
        let v: Value = serde_json::from_slice(body).ok()?;
        let obj = v.as_object()?;
        let code = text(obj.get("code"))?;
        if code.is_empty() {
            return None;
        }
        let errors = obj
            .get("errors")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .take(MAX_FIELD_ERRORS)
                    .filter_map(|e| {
                        let e = e.as_object()?;
                        Some(FieldError {
                            location: text(e.get("location")).unwrap_or_default(),
                            field: text(e.get("field")).unwrap_or_default(),
                            message: text(e.get("message")).unwrap_or_default(),
                            start: e.get("start").and_then(Value::as_u64),
                            end: e.get("end").and_then(Value::as_u64),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Some(Problem {
            status,
            code,
            title: text(obj.get("title")),
            detail: text(obj.get("detail")),
            request_id: text(obj.get("request_id")),
            approval_id: text(obj.get("approval_id")),
            required_permission: text(obj.get("required_permission")),
            retry_after_seconds: obj.get("retry_after_seconds").and_then(Value::as_u64),
            module: text(obj.get("module")),
            errors,
        })
    }

    /// A problem for an error response that carried no problem document.
    pub fn bare(status: u16) -> Problem {
        Problem {
            status,
            code: format!("http_{status}"),
            title: Some("The response carried no problem document.".to_owned()),
            ..Problem::default()
        }
    }

    /// Whether the change needs a two-person approval.
    pub fn is_approval_required(&self) -> bool {
        self.code == "approval_required"
    }

    /// Whether the change was refused on `If-Match` (412 or 428).
    pub fn is_precondition(&self) -> bool {
        self.code == "precondition_failed" || self.code == "precondition_required"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_problem() {
        let body = br#"{"type":"urn:rshoney:problem:forbidden","title":"T","status":403,
            "code":"forbidden","detail":"d","request_id":"req_1","required_permission":"x",
            "errors":[{"location":"query","field":"q","message":"m","start":1,"end":2},7]}"#;
        let p = Problem::parse(403, Some("application/problem+json"), body);
        let p = p.unwrap_or_default();
        assert_eq!(p.code, "forbidden");
        assert_eq!(p.status, 403);
        assert_eq!(p.errors.len(), 1);
        assert_eq!(p.errors.first().map(|e| e.start), Some(Some(1)));
    }

    #[test]
    fn refuses_non_problems() {
        assert!(Problem::parse(500, Some("text/html"), b"<html>").is_none());
        assert!(Problem::parse(500, Some("application/json"), b"[1]").is_none());
        assert!(Problem::parse(500, Some("application/json"), br#"{"code":7}"#).is_none());
        assert!(Problem::parse(500, None, br#"{"code":"x"}"#).is_none());
    }

    #[test]
    fn bounds_text() {
        let long = "x".repeat(10_000);
        let body = format!(r#"{{"code":"c","detail":"{long}"}}"#);
        let p = Problem::parse(400, Some("application/json"), body.as_bytes()).unwrap_or_default();
        assert_eq!(p.detail.map(|d| d.chars().count()), Some(MAX_TEXT));
    }
}
