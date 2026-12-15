//! Optimistic concurrency: entity tags on every editable resource, `If-Match` on every write.
//!
//! The tag of a resource is derived from its kind, identifier and store revision. A write
//! route declared with `.if_match()` in the contract requires the header (428 without it) and
//! fails with 412 when it does not match the current tag; the store write itself is a
//! compare-and-swap on the revision, so a race between the check and the write also ends in 412.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, header};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use rsh_core::Timestamp;

/// Strong entity tag (quoted) of `kind`/`id` at `revision`.
pub fn etag(kind: &str, id: &str, revision: u64) -> String {
    let mut h = Sha256::new();
    h.update(kind.as_bytes());
    h.update([0]);
    h.update(id.as_bytes());
    h.update([0]);
    h.update(revision.to_be_bytes());
    format!("\"{}\"", &hex::encode(h.finalize())[..20])
}

/// Adds `ETag` to a header map.
pub fn set_etag(headers: &mut HeaderMap, tag: &str) {
    if let Ok(v) = HeaderValue::from_str(tag) {
        headers.insert(header::ETAG, v);
    }
}

/// A parsed `If-Match` header (required).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfMatch {
    /// `*`: any current representation.
    Any,
    /// Listed strong tags.
    Tags(Vec<String>),
}

impl IfMatch {
    /// Parses the header value.
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        let bad = || {
            ApiError::new(ErrorCode::InvalidParameter).field(FieldProblem::new(
                Location::Header,
                "If-Match",
                "expects `*` or a list of quoted entity tags",
            ))
        };
        let v = value.trim();
        if v == "*" {
            return Ok(IfMatch::Any);
        }
        let mut tags = Vec::new();
        for part in v.split(',') {
            let p = part.trim();
            if p.starts_with("W/") {
                return Err(bad());
            }
            if p.len() < 2 || p.len() > 130 || !p.starts_with('"') || !p.ends_with('"') {
                return Err(bad());
            }
            let inner = &p[1..p.len() - 1];
            if inner.contains('"') || !inner.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(bad());
            }
            tags.push(p.to_owned());
            if tags.len() > 16 {
                return Err(bad());
            }
        }
        if tags.is_empty() {
            return Err(bad());
        }
        Ok(IfMatch::Tags(tags))
    }

    /// 412 unless the header matches `current`.
    pub fn check(&self, current: &str) -> Result<(), ApiError> {
        match self {
            IfMatch::Any => Ok(()),
            IfMatch::Tags(t) if t.iter().any(|x| x == current) => Ok(()),
            IfMatch::Tags(_) => Err(ApiError::new(ErrorCode::PreconditionFailed)
                .detail("the resource changed since it was read; fetch it again")),
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for IfMatch {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let mut values = parts.headers.get_all(header::IF_MATCH).iter();
        let Some(first) = values.next() else {
            return Err(ApiError::new(ErrorCode::PreconditionRequired)
                .detail("send If-Match with the ETag of the version you edited"));
        };
        if values.next().is_some() {
            return Err(ApiError::invalid_param(
                Location::Header,
                "If-Match",
                "send one If-Match header",
            ));
        }
        let text = first.to_str().map_err(|_| {
            ApiError::invalid_param(Location::Header, "If-Match", "not visible ASCII")
        })?;
        IfMatch::parse(text)
    }
}

/// Who created and last changed a stored object.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecordMeta {
    /// Creation time.
    pub created_at: Timestamp,
    /// Creator (principal identifier).
    pub created_by: String,
    /// Last change.
    pub updated_at: Timestamp,
    /// Last changer (principal identifier).
    pub updated_by: String,
}

impl RecordMeta {
    /// Metadata of a new object.
    pub fn new(at: Timestamp, by: &str) -> Self {
        Self {
            created_at: at,
            created_by: by.to_owned(),
            updated_at: at,
            updated_by: by.to_owned(),
        }
    }

    /// Records a change.
    pub fn touch(&mut self, at: Timestamp, by: &str) {
        self.updated_at = at;
        self.updated_by = by.to_owned();
    }
}

/// Metadata of a resource as served: stored metadata plus revision and entity tag.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct ViewMeta {
    /// Store revision (1 on creation).
    pub revision: u64,
    /// Entity tag to send in `If-Match` (also in the `ETag` header).
    pub etag: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Creator.
    pub created_by: String,
    /// Last change.
    pub updated_at: Timestamp,
    /// Last changer.
    pub updated_by: String,
}

impl ViewMeta {
    /// Builds the served metadata.
    pub fn of(meta: &RecordMeta, kind: &str, id: &str, revision: u64) -> Self {
        Self {
            revision,
            etag: etag(kind, id, revision),
            created_at: meta.created_at,
            created_by: meta.created_by.clone(),
            updated_at: meta.updated_at,
            updated_by: meta.updated_by.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_check() {
        let t = etag("decoy", "x", 3);
        assert_ne!(t, etag("decoy", "x", 4));
        let m = IfMatch::parse(&format!("{t}, \"other\"")).unwrap();
        assert!(m.check(&t).is_ok());
        assert!(m.check(&etag("decoy", "x", 4)).is_err());
        assert!(IfMatch::parse("W/\"a\"").is_err());
        assert!(IfMatch::parse("abc").is_err());
        assert!(IfMatch::parse("").is_err());
        assert_eq!(IfMatch::parse("*").unwrap(), IfMatch::Any);
    }
}
