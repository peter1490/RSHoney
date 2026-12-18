//! TAXII 2.1 behind the API's own authentication: `rsh-publish`'s server
//! (`taxii::handle_request`, reads and the write side) mounted under `/taxii2/`.
//!
//! **Authentication.** The API's middleware authenticates the request as for every route
//! (API key or identity-provider token in `Authorization: Bearer`; people and API keys only);
//! [`ApiTaxiiAuth`], the `TaxiiAuth` hook, names the TAXII principal after the API principal
//! and decides each collection from the permissions it holds.
//!
//! **Per-collection permission.** Each collection of the configuration may name the permission
//! that reads it and the one that writes it ([`CollectionPermission`]). Without an entry, a
//! collection is read with `data.read` and written by no one. A collection the caller may not
//! read answers `403` (and is listed with `can_read: false`); a write it may not make answers
//! `403`.
//!
//! **Audit.** Every write (`POST …/objects/`) is audited before the objects are stored (the
//! collection, the number of objects and bytes); a refused or failed one is recorded by the
//! middleware with its status. Reads are not audited, like the feed reads.
//!
//! **Store.** [`TaxiiMount::store`] is a [`TaxiiWriteStore`]; the default is `rsh-publish`'s
//! in-memory store, bounded by [`TaxiiWriteConfig`] (objects per request, object size, objects
//! per collection, statuses).
//!
//! **Errors.** Without a `[taxii]` configuration every TAXII route answers the API's own
//! `404 not_found` (`application/problem+json`, like every other API error). With one, the
//! server's answers, errors included, are TAXII 2.1's (`application/taxii+json;version=2.1`,
//! TAXII error message); refusals before the handler (authentication, limits) stay the API's.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::Bytes;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use parking_lot::Mutex;
use rsh_publish::taxii::{
    CollectionConfig, MemoryStore, TAXII_MEDIA_TYPE, TaxiiAuth, TaxiiConfig, TaxiiHttpRequest,
    TaxiiPrincipal, TaxiiResponse, TaxiiWriteConfig, TaxiiWriteStore, handle_request,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::app::{Ctx, Registrar};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::Op;
use crate::error::{ApiError, ErrorCode};

/// Where the TAXII server is mounted.
pub const MOUNT: &str = "/taxii2";
/// Most collection permission entries.
pub const MAX_COLLECTION_PERMISSIONS: usize = 1000;

/// The permissions of one collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionPermission {
    /// API root name.
    pub root: String,
    /// Collection identifier.
    pub collection: Uuid,
    /// Permission that reads it (default `data.read`).
    #[serde(default = "default_read")]
    pub read: Permission,
    /// Permission that writes it (absent: no one writes).
    #[serde(default)]
    pub write: Option<Permission>,
}

fn default_read() -> Permission {
    Permission::Read
}

/// The mounted server: its configuration, write limits, collection permissions and store.
pub struct TaxiiMount {
    config: Option<TaxiiConfig>,
    write: TaxiiWriteConfig,
    permissions: Vec<CollectionPermission>,
    /// The objects and statuses.
    pub store: Mutex<Box<dyn TaxiiWriteStore>>,
}

impl Default for TaxiiMount {
    fn default() -> Self {
        Self::disabled()
    }
}

/// Why a TAXII configuration was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TaxiiConfigError(pub String);

impl TaxiiMount {
    /// No server: every TAXII route answers `404`.
    pub fn disabled() -> Self {
        Self {
            config: None,
            write: TaxiiWriteConfig::default(),
            permissions: Vec::new(),
            store: Mutex::new(Box::new(MemoryStore::new())),
        }
    }

    /// The server of `config` over `store`. The discovery path becomes [`MOUNT`]`/` and API
    /// roots are announced under it (after `public_base_url` when set); `max_content_length`
    /// is at most `max_body_bytes`, the API's body limit.
    pub fn new(
        mut config: TaxiiConfig,
        write: TaxiiWriteConfig,
        permissions: Vec<CollectionPermission>,
        store: Box<dyn TaxiiWriteStore>,
        max_body_bytes: usize,
    ) -> Result<Self, TaxiiConfigError> {
        let fail = |m: String| Err(TaxiiConfigError(m));
        if config.api_roots.is_empty() {
            return fail("taxii.server: at least one API root".into());
        }
        let mut names = BTreeSet::new();
        for root in &config.api_roots {
            let ok = !root.name.is_empty()
                && root.name.len() <= 64
                && root
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
            if !ok {
                return fail(format!(
                    "taxii.server: API root name {:?} must be 1-64 characters of [a-z0-9_-]",
                    crate::error::clip(&root.name, 64)
                ));
            }
            if !names.insert(root.name.clone()) {
                return fail(format!("taxii.server: API root {} twice", root.name));
            }
            let mut ids = BTreeSet::new();
            for c in &root.collections {
                if !ids.insert(c.id) {
                    return fail(format!(
                        "taxii.server: collection {} twice in {}",
                        c.id, root.name
                    ));
                }
            }
        }
        if let Some(d) = &config.default_root
            && !names.contains(d)
        {
            return fail(format!("taxii.server: default_root {d} is not an API root"));
        }
        if permissions.len() > MAX_COLLECTION_PERMISSIONS {
            return fail(format!(
                "taxii.collections: at most {MAX_COLLECTION_PERMISSIONS} entries"
            ));
        }
        for p in &permissions {
            let known = config
                .api_roots
                .iter()
                .find(|r| r.name == p.root)
                .is_some_and(|r| r.collections.iter().any(|c| c.id == p.collection));
            if !known {
                return fail(format!(
                    "taxii.collections: {}/{} is not a configured collection",
                    crate::error::clip(&p.root, 64),
                    p.collection
                ));
            }
        }
        if config.max_page_size == 0 || config.default_page_size == 0 {
            return fail("taxii.server: page sizes must be positive".into());
        }
        let base = config
            .public_base_url
            .as_deref()
            .unwrap_or("")
            .trim_end_matches('/')
            .to_owned();
        config.public_base_url = Some(format!("{base}{MOUNT}"));
        config.discovery_path = "/".to_owned();
        config.max_content_length = config
            .max_content_length
            .min(u64::try_from(max_body_bytes).unwrap_or(u64::MAX));
        Ok(Self {
            config: Some(config),
            write,
            permissions,
            store: Mutex::new(store),
        })
    }

    fn read_permission(&self, root: &str, c: &Uuid) -> Permission {
        self.permissions
            .iter()
            .find(|p| p.root == root && p.collection == *c)
            .map_or(Permission::Read, |p| p.read)
    }

    fn write_permission(&self, root: &str, c: &Uuid) -> Option<Permission> {
        self.permissions
            .iter()
            .find(|p| p.root == root && p.collection == *c)
            .and_then(|p| p.write)
    }

    /// Every permission the configuration names.
    fn named_permissions(&self) -> BTreeSet<Permission> {
        let mut out: BTreeSet<Permission> = [Permission::Read].into();
        for p in &self.permissions {
            out.insert(p.read);
            if let Some(w) = p.write {
                out.insert(w);
            }
        }
        out
    }
}

/// The `TaxiiAuth` hook over a principal the API authenticated: the TAXII principal is the
/// API principal, collections are decided from the permissions it holds directly.
pub struct ApiTaxiiAuth<'a> {
    mount: &'a TaxiiMount,
    principal: String,
    held: BTreeSet<Permission>,
}

impl TaxiiAuth for ApiTaxiiAuth<'_> {
    fn authenticate(&self, _authorization: Option<&str>) -> Option<TaxiiPrincipal> {
        // The API's middleware authenticated the request before the handler ran.
        Some(TaxiiPrincipal {
            name: self.principal.clone(),
        })
    }

    fn can_read(&self, _who: &TaxiiPrincipal, root: &str, collection: &CollectionConfig) -> bool {
        self.held
            .contains(&self.mount.read_permission(root, &collection.id))
    }

    fn can_write(&self, _who: &TaxiiPrincipal, root: &str, collection: &CollectionConfig) -> bool {
        self.mount
            .write_permission(root, &collection.id)
            .is_some_and(|p| self.held.contains(&p))
    }

    fn challenge(&self) -> String {
        "Bearer realm=\"rshoney\"".to_owned()
    }
}

/// An envelope of objects to add (TAXII 2.1 §3.6, `POST …/objects/`).
#[derive(Clone, Debug, Deserialize, JsonSchema)]
pub struct TaxiiEnvelopeIn {
    /// STIX 2.1 objects (each with `type`, `id` = `type--uuid`, optional `spec_version` 2.1,
    /// RFC 3339 `created` and `modified`).
    pub objects: Vec<serde_json::Value>,
}

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.port(|| Arc::new(TaxiiMount::disabled()));
    let auth = Access::Authenticated;
    let reads: [(&str, &str, &str, &str); 8] = [
        (
            "/taxii2/",
            "getTaxiiDiscovery",
            "TAXII discovery",
            "The server and its API roots (under `/taxii2/`).",
        ),
        (
            "/taxii2/{root}/",
            "getTaxiiApiRoot",
            "TAXII API root",
            "Title, versions and `max_content_length` of an API root.",
        ),
        (
            "/taxii2/{root}/collections/",
            "listTaxiiCollections",
            "TAXII collections",
            "Every collection of the API root, with what the caller may do (`can_read`, \
             `can_write`).",
        ),
        (
            "/taxii2/{root}/collections/{collection}/",
            "getTaxiiCollection",
            "TAXII collection",
            "One collection, with what the caller may do.",
        ),
        (
            "/taxii2/{root}/collections/{collection}/objects/",
            "getTaxiiObjects",
            "TAXII objects of a collection",
            "An envelope of STIX objects (`added_after`, `limit`, `next`, `match[id]`, \
             `match[type]`, `match[version]`); needs the collection's read permission.",
        ),
        (
            "/taxii2/{root}/collections/{collection}/objects/{object}/",
            "getTaxiiObject",
            "TAXII object versions",
            "The versions of one STIX object; needs the collection's read permission.",
        ),
        (
            "/taxii2/{root}/collections/{collection}/manifest/",
            "getTaxiiManifest",
            "TAXII manifest of a collection",
            "Identifiers, versions and dates of the collection's objects; needs its read \
             permission.",
        ),
        (
            "/taxii2/{root}/status/{status}/",
            "getTaxiiStatus",
            "TAXII status of an earlier write",
            "The status resource of one of the caller's own writes.",
        ),
    ];
    for (path, id, summary, describe) in reads {
        // `not_found` on every route, discovery included: a deployment without `[taxii]`.
        let mut op = Op::get(path, id, auth)
            .summary(summary)
            .describe(describe)
            .ok_media(200, TAXII_MEDIA_TYPE, None, "The TAXII resource.")
            .error(ErrorCode::NotFound);
        for (name, what) in [
            ("root", "API root name."),
            ("collection", "Collection identifier (UUID)."),
            ("object", "STIX object identifier."),
            ("status", "Status identifier (UUID)."),
        ] {
            if path.contains(&format!("{{{name}}}")) {
                op = op.path_param::<String>(name, what);
            }
        }
        r.add(op, serve_get);
    }
    r.add(
        Op::post(
            "/taxii2/{root}/collections/{collection}/objects/",
            "addTaxiiObjects",
            auth,
        )
        .summary("Add STIX objects to a TAXII collection")
        .describe(
            "TAXII 2.1 write (`Content-Type: application/taxii+json;version=2.1`): needs the \
             write permission the configuration names for the collection (none by default). \
             Each object is validated (`type`, `id`, `spec_version`, `created`, `modified`, \
             size) and stored or reported as a failure; the `202` carries the status resource. \
             Audited before anything is stored.",
        )
        .path_param::<String>("root", "API root name.")
        .path_param::<String>("collection", "Collection identifier (UUID).")
        .body_media::<TaxiiEnvelopeIn>(TAXII_MEDIA_TYPE)
        .ok_media(202, TAXII_MEDIA_TYPE, None, "The status of the write.")
        .error(ErrorCode::NotFound),
        serve_post,
    );
}

fn taxii_error(status: StatusCode, title: &str, description: &str) -> Response {
    let body = json!({
        "title": title,
        "description": description,
        "http_status": status.as_u16().to_string(),
    });
    let mut resp = (status, serde_json::to_vec(&body).unwrap_or_default()).into_response();
    if let Some(code) = code_of(status) {
        resp.extensions_mut().insert(code);
    }
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(TAXII_MEDIA_TYPE),
    );
    resp
}

/// The API error code of a TAXII error status (what the audit record of a failure names).
fn code_of(status: StatusCode) -> Option<ErrorCode> {
    Some(match status.as_u16() {
        200..=299 => return None,
        401 => ErrorCode::Unauthenticated,
        403 => ErrorCode::Forbidden,
        404 => ErrorCode::NotFound,
        405 => ErrorCode::MethodNotAllowed,
        406 => ErrorCode::NotAcceptable,
        409 => ErrorCode::Conflict,
        413 => ErrorCode::PayloadTooLarge,
        415 => ErrorCode::UnsupportedMediaType,
        422 => ErrorCode::ValidationFailed,
        429 => ErrorCode::RateLimited,
        400..=499 => ErrorCode::BadRequest,
        503 => ErrorCode::Unavailable,
        _ => ErrorCode::Internal,
    })
}

fn to_response(t: TaxiiResponse) -> Response {
    let status = StatusCode::from_u16(t.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut resp = (status, t.body).into_response();
    if let Some(code) = code_of(status) {
        resp.extensions_mut().insert(code);
    }
    let h = resp.headers_mut();
    for (k, v) in &t.headers {
        if let (Ok(k), Ok(v)) = (HeaderName::try_from(k.as_str()), HeaderValue::from_str(v)) {
            h.insert(k, v);
        }
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn header_str(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// `(root, collection)` of a write path (`/{root}/collections/{id}/objects/`).
fn write_target(path: &str) -> Option<(&str, Uuid)> {
    let segs: Vec<&str> = path.strip_prefix('/')?.strip_suffix('/')?.split('/').collect();
    match segs.as_slice() {
        [root, "collections", id, "objects"] => Some((root, Uuid::parse_str(id).ok()?)),
        _ => None,
    }
}

/// `(root, collection)` of any path under a collection (`/{root}/collections/{id}/…`).
fn collection_of(path: &str) -> Option<(&str, Uuid)> {
    let mut segs = path.strip_prefix('/')?.split('/');
    let root = segs.next()?;
    if segs.next()? != "collections" {
        return None;
    }
    Some((root, Uuid::parse_str(segs.next()?).ok()?))
}

async fn serve(ctx: Ctx, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let mount = match ctx.port::<TaxiiMount>() {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    // No TAXII server here: the API itself answers, in its own problem form, like any route
    // whose resource does not exist. TAXII's error form is for the server's own answers.
    let Some(config) = &mount.config else {
        return ApiError::new(ErrorCode::NotFound)
            .detail("TAXII is not configured on this deployment")
            .into_response();
    };
    let Some(path) = uri.path().strip_prefix(MOUNT) else {
        return taxii_error(StatusCode::NOT_FOUND, "Not found", "");
    };
    let held: BTreeSet<Permission> = mount
        .named_permissions()
        .into_iter()
        .filter(|p| ctx.holds(*p))
        .collect();
    let auth = ApiTaxiiAuth {
        mount: &mount,
        principal: ctx.principal().id.clone(),
        held,
    };
    if method == Method::POST
        && let Some((root, coll)) = write_target(path)
        && mount
            .write_permission(root, &coll)
            .is_some_and(|p| auth.held.contains(&p))
    {
        let declared = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("objects").and_then(|o| o.as_array()).map(Vec::len));
        let audited = ctx
            .audit(
                AuditEvent::object("taxii_collection", format!("{root}/{coll}")).detail(json!({
                    "objects": declared,
                    "bytes": body.len(),
                })),
            )
            .await;
        if let Err(e) = audited {
            return e.into_response();
        }
    }
    let req = TaxiiHttpRequest {
        method: method.as_str(),
        path,
        query: uri.query().unwrap_or(""),
        accept: header_str(&headers, header::ACCEPT),
        content_type: header_str(&headers, header::CONTENT_TYPE),
        authorization: None,
        body: &body,
    };
    let now = rsh_publish::timestamp::Timestamp::now(ctx.env());
    let resp = {
        let mut store = mount.store.lock();
        handle_request(config, &mount.write, store.as_mut(), &auth, &req, now)
    };
    if method == Method::POST && resp.status == 202 {
        tracing::info!(principal = %auth.principal, path = %crate::error::clip(path, 256), "TAXII objects added");
    }
    // A read refused on a collection is recorded like any refused permission (writes are
    // recorded by the framework, as every failed audited operation).
    if method == Method::GET
        && resp.status == 403
        && let Some((root, coll)) = collection_of(path)
    {
        let _ = ctx.require(mount.read_permission(root, &coll)).await;
    }
    to_response(resp)
}

async fn serve_get(ctx: Ctx, method: Method, uri: Uri, headers: HeaderMap) -> Response {
    serve(ctx, method, uri, headers, Bytes::new()).await
}

async fn serve_post(ctx: Ctx, uri: Uri, headers: HeaderMap, body: Bytes) -> Result<Response, ApiError> {
    Ok(serve(ctx, Method::POST, uri, headers, body).await)
}
