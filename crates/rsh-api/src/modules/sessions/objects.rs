//! Evidence download by hash (`downloadObject`), hardened: the object store holds bytes an
//! attacker sent (request bodies, uploaded files) next to the platform's own recordings and
//! packages, and an analyst's browser must never be handed a payload it could run or render.
//!
//! Every download is `application/octet-stream`, `Content-Disposition: attachment` with a
//! neutral name (`<sha256>.bin`), `nosniff`, a `Content-Security-Policy` under which nothing
//! loads or runs, never cached; it needs `evidence.download` and is audited before any byte is
//! served (a refusal is audited as `failed` by the framework). On top of that:
//!
//! * an object the [`ObjectCatalog`] knows as **captured content** (a request or response body,
//!   an uploaded file), or a sample the artifacts module catalogues, is never served raw:
//!   `policy_violation`, pointing to the session replay (bytes as data) and the artifacts
//!   module's encrypted archive;
//! * an object of unknown origin whose first bytes look like something an operating system or a
//!   browser would run or render (PE, ELF, Mach-O, scripts with `#!`, HTML, SVG, XML,
//!   JavaScript, PDF) is refused the same way;
//! * only what is identified is served to who has `evidence.download` alone ([`marks::raw`]):
//!   a session's manifest, a capture of a session with nothing marked, a package the platform
//!   built. A body of a session is served to nobody; anything else needs
//!   `credentials.cleartext` and is recorded as a reveal.

use std::collections::HashMap;
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use base64::Engine;
use http::{HeaderValue, StatusCode, header};
use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::Sha256Digest;
use rsh_core::ports::ObjectStore;
use serde_json::json;

use super::marks;
use super::model::{SessionStore, session_fields};
use crate::app::{ApiPath, Ctx};
use crate::audit::AuditEvent;
use crate::authz::Permission;
use crate::error::{ApiError, ErrorCode};
use crate::list::ListQuery;
use crate::macros::api_enum;
use crate::modules::artifacts::model::ArtifactCatalog;
use crate::modules::reports::access::keeps_internals;
use crate::modules::sharing::opsec::INTERNALS_PERMISSION;

/// Content-Security-Policy the handler sets on every download: nothing loads, nothing runs, and
/// the document is sandboxed (the edge layer keeps a policy a handler set).
pub const DOWNLOAD_CSP: &str = "default-src 'none'; sandbox; frame-ancestors 'none'";
/// Sessions examined by the default catalog's fallback lookup.
pub const MAX_LOOKUP_SESSIONS: usize = 10_000;
/// Transactions examined per session by that lookup.
pub const MAX_LOOKUP_TRANSACTIONS: usize = 1000;

api_enum! {
    /// What an object of the store is.
    pub enum ObjectKind {
        /// A recording the platform made (packet capture, key log, notes).
        Recording => "recording",
        /// Bytes an attacker sent or a decoy answered (bodies, uploaded files).
        CapturedContent => "captured_content",
        /// A package the platform built (encrypted archive, report).
        Package => "package",
    }
}

/// Knows what each stored object is (production: the object metadata the ingest writes with
/// each object in `rsh-store`).
pub trait ObjectCatalog: Send + Sync + 'static {
    /// The kind of `sha256`, when known.
    fn kind<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<ObjectKind>, String>>;
}

/// Default [`ObjectCatalog`]: registered kinds, then the session store (a session's capture is a
/// recording; a transaction's request or response body is captured content).
pub struct SessionObjectCatalog {
    sessions: Arc<dyn SessionStore>,
    known: RwLock<HashMap<Sha256Digest, ObjectKind>>,
}

impl SessionObjectCatalog {
    /// A catalog over `sessions`.
    pub fn new(sessions: Arc<dyn SessionStore>) -> Self {
        Self {
            sessions,
            known: RwLock::new(HashMap::new()),
        }
    }

    /// Records the kind of an object (bounded: 1 000 000 entries); false when full.
    pub fn register(&self, sha256: Sha256Digest, kind: ObjectKind) -> bool {
        let mut k = self.known.write();
        if k.len() >= 1_000_000 && !k.contains_key(&sha256) {
            return false;
        }
        k.insert(sha256, kind);
        true
    }
}

impl ObjectCatalog for SessionObjectCatalog {
    fn kind<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<ObjectKind>, String>> {
        Box::pin(async move {
            if let Some(k) = self.known.read().get(sha256) {
                return Ok(Some(*k));
            }
            let q = ListQuery::all(session_fields(), MAX_LOOKUP_SESSIONS);
            let page = self.sessions.search(&q).await.map_err(|e| e.to_string())?;
            for s in page.items {
                if s.capture_sha256.as_ref() == Some(sha256) {
                    return Ok(Some(ObjectKind::Recording));
                }
                let Some((rec, _)) = self
                    .sessions
                    .get(s.id, MAX_LOOKUP_TRANSACTIONS)
                    .await
                    .map_err(|e| e.to_string())?
                else {
                    continue;
                };
                let hex = sha256.to_hex();
                let hit = rec.transactions.iter().any(|t| {
                    t.request_sha256.as_ref() == Some(sha256)
                        || t.response_sha256.as_ref() == Some(sha256)
                        || t.event.rshoney.capture.as_ref().is_some_and(|c| {
                            c.extra.get("request_sha256").and_then(|v| v.as_str())
                                == Some(hex.as_str())
                        })
                });
                if hit {
                    return Ok(Some(ObjectKind::CapturedContent));
                }
            }
            Ok(None)
        })
    }
}

/// Why the first bytes of an object look runnable or renderable, if they do.
pub fn runnable_or_renderable(bytes: &[u8]) -> Option<&'static str> {
    let head = bytes.get(..bytes.len().min(512)).unwrap_or_default();
    let magic: &[(&[u8], &str)] = &[
        (b"MZ", "a Windows executable"),
        (b"\x7fELF", "an ELF executable"),
        (b"\xfe\xed\xfa\xce", "a Mach-O executable"),
        (b"\xfe\xed\xfa\xcf", "a Mach-O executable"),
        (b"\xce\xfa\xed\xfe", "a Mach-O executable"),
        (b"\xcf\xfa\xed\xfe", "a Mach-O executable"),
        (b"\xca\xfe\xba\xbe", "a universal binary or class file"),
        (b"#!", "a script"),
        (b"%PDF", "a PDF document"),
        (b"\0asm", "WebAssembly"),
    ];
    if let Some((_, why)) = magic.iter().find(|(m, _)| head.starts_with(m)) {
        return Some(why);
    }
    // Markup and scripts, after a byte-order mark and white space, case-insensitive.
    let text = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head);
    let start = text
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(text.len());
    let lower: Vec<u8> = text.get(start..).unwrap_or_default().to_ascii_lowercase();
    let markup: &[(&[u8], &str)] = &[
        (b"<!doctype", "an HTML document"),
        (b"<html", "an HTML document"),
        (b"<head", "an HTML document"),
        (b"<body", "an HTML document"),
        (b"<script", "a script"),
        (b"<svg", "an SVG image"),
        (b"<?xml", "an XML document"),
        (b"<iframe", "an HTML document"),
    ];
    if let Some((_, why)) = markup.iter().find(|(m, _)| lower.starts_with(m)) {
        return Some(why);
    }
    let window = lower.get(..lower.len().min(512)).unwrap_or_default();
    let has = |needle: &[u8]| window.windows(needle.len()).any(|w| w == needle);
    if has(b"<script") || has(b"javascript:") {
        return Some("a script");
    }
    None
}

fn refuse(what: &str, sha: &Sha256Digest) -> ApiError {
    ApiError::new(ErrorCode::PolicyViolation).detail(format!(
        "{what} is never served raw: read it as data in the session replay \
         (GET /api/v1/sessions/{{id}}/replay), or, for an artifact, request an encrypted \
         archive (POST /api/v1/artifacts/{}/archive)",
        sha.to_hex()
    ))
}

/// Whether the artifacts module knows `sha` as a sample (captured content by definition).
async fn known_artifact(ctx: &Ctx, sha: &Sha256Digest) -> Result<bool, ApiError> {
    let Ok(catalog) = ctx.port::<dyn ArtifactCatalog>() else {
        return Ok(false);
    };
    match catalog.get(sha).await {
        Ok(found) => Ok(found.is_some()),
        Err(e) => {
            tracing::warn!(error = %e, "artifact catalog unavailable");
            Err(ApiError::unavailable())
        }
    }
}

/// `GET /api/v1/objects/{sha256}`.
pub(super) async fn download(
    ctx: Ctx,
    ApiPath(sha): ApiPath<Sha256Digest>,
) -> Result<Response, ApiError> {
    let objects = ctx.port::<dyn ObjectStore>()?;
    if !objects
        .exists(&sha)
        .await
        .map_err(|_| ApiError::unavailable())?
    {
        return Err(ApiError::not_found("object"));
    }
    // A report that kept internals is read by who may have them.
    if keeps_internals(&ctx, &sha.to_hex()).await? {
        ctx.require(INTERNALS_PERMISSION).await?;
    }
    let kind = ctx
        .port::<dyn ObjectCatalog>()?
        .kind(&sha)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "object catalog unavailable");
            ApiError::unavailable()
        })?;
    // What the captures bucket alone says is a recording is asked about too: a farm keeps the
    // files an attacker uploads there.
    let kind = match kind {
        None | Some(ObjectKind::Recording) if known_artifact(&ctx, &sha).await? => {
            Some(ObjectKind::CapturedContent)
        }
        k => k,
    };
    if kind == Some(ObjectKind::CapturedContent) {
        return Err(refuse(
            "Captured content (a body or a file an attacker sent)",
            &sha,
        ));
    }
    // Read and check before recording the download; nothing leaves before the audit record.
    let bytes = objects
        .get(&sha)
        .await
        .map_err(|_| ApiError::unavailable())?
        .ok_or_else(|| ApiError::not_found("object"))?;
    if Sha256Digest::of(&bytes) != sha {
        tracing::error!(sha256 = %sha, "object store returned bytes that do not match the digest");
        return Err(ApiError::internal());
    }
    // Only what is identified is served raw. What holds a credential, or may, leaves only for
    // who may read clear passwords, recorded as a reveal before a byte goes.
    match marks::raw(&ctx, &sha, kind, &bytes).await? {
        marks::Raw::Open => {}
        marks::Raw::Never(what) => return Err(refuse(&what, &sha)),
        marks::Raw::Reveal(why) => {
            let decision = ctx
                .require(Permission::CleartextPasswords)
                .await
                .map_err(|e| e.detail(why.detail()))?;
            marks::reveal(
                &ctx,
                &decision,
                "object",
                sha.to_hex(),
                json!({ "why": why, "bytes": bytes.len() }),
            )
            .await?;
        }
    }
    ctx.audit(AuditEvent::object("object", sha.to_hex()).detail(json!({
        "sha256": sha.to_hex(),
        "kind": kind.map(ObjectKind::as_str),
    })))
    .await?;
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}.bin\"", sha.to_hex()))
    {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(DOWNLOAD_CSP),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    let b64 = base64::engine::general_purpose::STANDARD.encode(sha.0);
    if let Ok(v) = HeaderValue::from_str(&format!("sha-256={b64}")) {
        h.insert("digest", v);
    }
    Ok((StatusCode::OK, resp).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffing() {
        for (b, yes) in [
            (&b"MZ\x90\0"[..], true),
            (b"\x7fELF\x02", true),
            (b"#!/bin/sh\nid", true),
            (b"%PDF-1.7", true),
            (b"\xef\xbb\xbf  <!DOCTYPE html><p>", true),
            (b"<SVG onload=alert(1)>", true),
            (b"<?xml version=\"1.0\"?>", true),
            (b"GET / HTTP/1.1\r\n\r\n<script>alert(1)</script>", true),
            (b"\xd4\xc3\xb2\xa1pcap", false),
            (b"\x0a\x0d\x0d\x0apcapng", false),
            (b"PK\x03\x04encrypted", false),
            (b"CLIENT_RANDOM 00 11", false),
            (b"", false),
        ] {
            assert_eq!(runnable_or_renderable(b).is_some(), yes, "{b:?}");
        }
    }
}
