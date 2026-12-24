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
//! **Feeds as collections.** Every published feed of format `stix` (the API's and the
//! pipeline's) is a collection of the default API root (the first one without `default_root`),
//! its identifier the feed's UUID. Its objects are rendered from the feed at each request
//! ([`super::serve`]), so a withdrawal, an expiry or an allow-list entry applies at once; it is
//! read with `data.read` and written by no one.
//!
//! **Store.** Objects written to the configured collections and their status resources are kept
//! in the `taxii_object` and `taxii_status` repositories (the state store on the store back
//! end), bounded by [`TaxiiWriteConfig`] and the repository capacities. A write is answered
//! only once it is stored; each request reads what it needs from there, so several API
//! processes serve the same collections.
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
use rsh_publish::taxii::{
    CollectionConfig, MemoryStore, StoredObject, TAXII_MEDIA_TYPE, TaxiiAuth, TaxiiConfig,
    TaxiiHttpRequest, TaxiiPrincipal, TaxiiResponse, TaxiiStatus, TaxiiStore, TaxiiWriteConfig,
    TaxiiWriteStore, handle_request,
};
use rsh_publish::timestamp::Timestamp as PublishTime;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::model::{Feed, FeedFormat, FeedOrigin, PublicationState};
use super::serve::{MAX_SERVED, Rendering, Suppression, stix_objects};
use super::{engine, feeds, names, pipeline, port_down};
use crate::app::{Ctx, Registrar};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::Op;
use crate::error::{ApiError, ErrorCode};
use crate::modules::artifacts::model::Tlp;
use crate::store::{Repository, StoreError};

/// Where the TAXII server is mounted.
pub const MOUNT: &str = "/taxii2";
/// Most collection permission entries.
pub const MAX_COLLECTION_PERMISSIONS: usize = 1000;
/// Most feeds served as collections.
pub const MAX_FEED_COLLECTIONS: usize = 1000;
/// Most written objects kept over all collections.
pub const MAX_WRITTEN_OBJECTS: usize = 100_000;
/// Most status resources kept over all API roots (`max_statuses` bounds each root).
pub const MAX_STATUS_RECORDS: usize = 50_000;

/// One object written to a collection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TaxiiObjectRecord {
    /// API root.
    pub root: String,
    /// Collection.
    pub collection: Uuid,
    /// When the server added it.
    pub date_added: PublishTime,
    /// STIX identifier.
    pub id: String,
    /// STIX type.
    pub stix_type: String,
    /// Version (empty: a cyber-observable, which has none).
    pub version: String,
    /// The object.
    pub object: serde_json::Value,
}

/// The status resource of one write.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TaxiiStatusRecord {
    /// API root.
    pub root: String,
    /// The status.
    pub status: TaxiiStatus,
}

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

/// The mounted server: its configuration, write limits and collection permissions.
pub struct TaxiiMount {
    config: Option<TaxiiConfig>,
    write: TaxiiWriteConfig,
    permissions: Vec<CollectionPermission>,
    /// The deployment's object type of client fingerprints ([`names`]).
    fingerprint_type: Option<String>,
    /// The deployment's marking definition of TLP:AMBER+STRICT.
    amber_strict_marking: Option<String>,
    /// The marking of what neither its entry nor its feed marks.
    default_tlp: Tlp,
}

/// The marking of an indicator nobody marked, unless the deployment sets one.
pub const DEFAULT_TLP: Tlp = Tlp::Amber;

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
            fingerprint_type: None,
            amber_strict_marking: None,
            default_tlp: DEFAULT_TLP,
        }
    }

    /// Sets the marking of what neither its entry nor its feed marks ([`DEFAULT_TLP`]).
    pub fn with_default_tlp(mut self, default_tlp: Option<Tlp>) -> Self {
        self.default_tlp = default_tlp.unwrap_or(DEFAULT_TLP);
        self
    }

    /// Sets the names and markings the deployment chooses: the STIX object type of client
    /// fingerprints (`x-…`) and the marking definition of TLP:AMBER+STRICT.
    pub fn with_partner_names(
        mut self,
        fingerprint_type: Option<String>,
        amber_strict_marking: Option<String>,
    ) -> Result<Self, TaxiiConfigError> {
        if let Some(t) = &fingerprint_type
            && !names::valid_object_type(t)
        {
            return Err(TaxiiConfigError(format!(
                "taxii.fingerprint_object_type: `x-` and lowercase letters, digits and hyphens, \
                 not {:?}",
                crate::error::clip(t, 64)
            )));
        }
        if let Some(id) = &amber_strict_marking
            && !rsh_publish::format::stix::valid_stix_id(id, Some("marking-definition"))
        {
            return Err(TaxiiConfigError(
                "taxii.amber_strict_marking: a marking-definition identifier".to_owned(),
            ));
        }
        self.fingerprint_type = fingerprint_type;
        self.amber_strict_marking = amber_strict_marking;
        Ok(self)
    }

    /// The object type of client fingerprints the deployment sets.
    pub fn fingerprint_type(&self) -> Option<&str> {
        self.fingerprint_type.as_deref()
    }

    /// The server of `config`. The discovery path becomes [`MOUNT`]`/` and API
    /// roots are announced under it (after `public_base_url` when set); `max_content_length`
    /// is at most `max_body_bytes`, the API's body limit.
    pub fn new(
        mut config: TaxiiConfig,
        write: TaxiiWriteConfig,
        permissions: Vec<CollectionPermission>,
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
                && root.name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'
                });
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
            fingerprint_type: None,
            amber_strict_marking: None,
            default_tlp: DEFAULT_TLP,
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
    /// Collections filled from feeds: nothing is written to them.
    feeds: BTreeSet<Uuid>,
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
        !self.feeds.contains(&collection.id)
            && self
                .mount
                .write_permission(root, &collection.id)
                .is_some_and(|p| self.held.contains(&p))
    }

    fn challenge(&self) -> String {
        "Bearer realm=\"api\"".to_owned()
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
    r.repository::<TaxiiObjectRecord>("taxii_object", MAX_WRITTEN_OBJECTS);
    r.repository::<TaxiiStatusRecord>("taxii_status", MAX_STATUS_RECORDS);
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
    let segs: Vec<&str> = path
        .strip_prefix('/')?
        .strip_suffix('/')?
        .split('/')
        .collect();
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

/// A store of one request, noting what the request adds so that it can be kept.
#[derive(Default)]
struct Recording {
    store: MemoryStore,
    objects: Vec<(String, Uuid, StoredObject)>,
    statuses: Vec<(String, TaxiiStatus)>,
}

impl TaxiiStore for Recording {
    fn objects(&self, root: &str, collection: &Uuid) -> Option<&[StoredObject]> {
        self.store.objects(root, collection)
    }

    fn status(&self, root: &str, id: &Uuid) -> Option<TaxiiStatus> {
        self.store.status(root, id)
    }
}

impl TaxiiWriteStore for Recording {
    fn add_objects(
        &mut self,
        root: &str,
        collection: &Uuid,
        objects: Vec<StoredObject>,
        max_objects: usize,
    ) -> Vec<Result<bool, String>> {
        let offered = objects.clone();
        let out = self
            .store
            .add_objects(root, collection, objects, max_objects);
        for (object, added) in offered.into_iter().zip(&out) {
            if matches!(added, Ok(true)) {
                self.objects.push((root.to_owned(), *collection, object));
            }
        }
        out
    }

    fn put_status(&mut self, root: &str, status: TaxiiStatus, max_statuses: usize) {
        self.statuses.push((root.to_owned(), status.clone()));
        self.store.put_status(root, status, max_statuses);
    }

    fn next_sequence(&mut self) -> u64 {
        self.store.next_sequence()
    }
}

/// The published feeds of format `stix`, the API's first, then those the pipeline publishes.
async fn stix_feeds(ctx: &Ctx) -> Result<Vec<Feed>, ApiError> {
    let now = ctx.now();
    let mut all: Vec<Feed> = feeds(ctx)?
        .scan(MAX_SERVED)
        .await?
        .into_iter()
        .map(|(_, v)| v.value)
        .collect();
    if let Some(p) = pipeline(ctx) {
        all.extend(p.collections().await.map_err(port_down)?);
    }
    all.retain(|f| {
        f.format == FeedFormat::Stix && f.effective_publication(now) == PublicationState::Active
    });
    all.truncate(MAX_FEED_COLLECTIONS);
    Ok(all)
}

/// `config` with a collection for every feed, in the default root.
fn with_feeds(config: &TaxiiConfig, feeds: &[Feed]) -> (TaxiiConfig, Option<String>) {
    let mut config = config.clone();
    let default = config.default_root.clone();
    let root = match &default {
        Some(d) => config.api_roots.iter_mut().find(|r| &r.name == d),
        None => config.api_roots.first_mut(),
    };
    let Some(root) = root else {
        return (config, None);
    };
    for f in feeds {
        let id = f.id.uuid();
        if root.collections.iter().all(|c| c.id != id) {
            root.collections.push(CollectionConfig {
                id,
                title: f.name.clone(),
                description: f.description.clone(),
                can_read: true,
            });
        }
    }
    let name = root.name.clone();
    (config, Some(name))
}

/// The objects of a feed's collection, as they are now.
async fn fill_from_feed(
    ctx: &Ctx,
    store: &mut MemoryStore,
    root: &str,
    feed: &Feed,
    rendering: &Rendering<'_>,
) -> Result<(), ApiError> {
    let now = ctx.now();
    let (entries, tombstones) = match (feed.origin, pipeline(ctx)) {
        (FeedOrigin::Pipeline, Some(p)) => (
            p.all(feed.id, MAX_SERVED).await.map_err(port_down)?,
            Vec::new(),
        ),
        _ => {
            let eng = engine(ctx)?;
            (
                eng.all(feed.id, MAX_SERVED).await.map_err(port_down)?,
                eng.tombstones(feed.id, now).await.map_err(port_down)?,
            )
        }
    };
    let Some(entries) = entries else {
        return Err(ApiError::unavailable().detail(format!(
            "the feed holds more than {MAX_SERVED} entries and is not served cut short"
        )));
    };
    let suppression = Suppression::load(ctx).await?;
    let at = |t: rsh_core::Timestamp| PublishTime::from_unix_millis(t.unix_millis());
    let mut objects = Vec::new();
    for (added, object) in stix_objects(feed, rendering, &entries, &tombstones, &suppression, now) {
        let text = |k: &str| {
            object
                .get(k)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        // A marking definition is never changed: its version is its creation.
        let version = match text("modified") {
            v if v.is_empty() => text("created"),
            v => v,
        };
        objects.push(StoredObject {
            date_added: at(added),
            id: text("id"),
            stix_type: text("type"),
            version,
            object,
        });
    }
    store.add_objects(root, &feed.id.uuid(), objects, usize::MAX);
    Ok(())
}

/// The written objects of a collection and the statuses of its API root.
async fn fill_written(
    ctx: &Ctx,
    store: &mut MemoryStore,
    root: &str,
    collection: Option<Uuid>,
    max_statuses: usize,
) -> Result<(), ApiError> {
    if let Some(collection) = collection {
        let prefix = format!("{root}/{collection}/");
        let objects: Vec<StoredObject> = ctx
            .port::<dyn Repository<TaxiiObjectRecord>>()?
            .scan(MAX_WRITTEN_OBJECTS)
            .await?
            .into_iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| StoredObject {
                date_added: v.value.date_added,
                id: v.value.id,
                stix_type: v.value.stix_type,
                version: v.value.version,
                object: v.value.object,
            })
            .collect();
        store.add_objects(root, &collection, objects, usize::MAX);
    }
    let prefix = format!("{root}/");
    for (k, v) in ctx
        .port::<dyn Repository<TaxiiStatusRecord>>()?
        .scan(MAX_STATUS_RECORDS)
        .await?
    {
        if k.starts_with(&prefix) {
            store.put_status(root, v.value.status, max_statuses);
        }
    }
    Ok(())
}

/// Stores what a write added: its objects, then its status.
async fn keep(ctx: &Ctx, recorded: Recording, max_statuses: usize) -> Result<(), ApiError> {
    let objects = ctx.port::<dyn Repository<TaxiiObjectRecord>>()?;
    for (root, collection, o) in recorded.objects {
        let digest = Sha256::digest(format!("{}|{}", o.id, o.version).as_bytes());
        let key = format!("{root}/{collection}/{}", hex::encode(digest));
        let record = TaxiiObjectRecord {
            root,
            collection,
            date_added: o.date_added,
            id: o.id,
            stix_type: o.stix_type,
            version: o.version,
            object: o.object,
        };
        match objects.insert(&key, record).await {
            Ok(_) | Err(StoreError::AlreadyExists) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let statuses = ctx.port::<dyn Repository<TaxiiStatusRecord>>()?;
    for (root, status) in recorded.statuses {
        let prefix = format!("{root}/");
        let key = format!("{prefix}{}", status.id);
        // The oldest of the root make room.
        let mut held: Vec<_> = statuses
            .scan(MAX_STATUS_RECORDS)
            .await?
            .into_iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .collect();
        held.sort_by_key(|(_, v)| v.value.status.request_timestamp);
        let excess = held
            .len()
            .saturating_add(1)
            .saturating_sub(max_statuses.max(1));
        for (k, v) in held.into_iter().take(excess) {
            match statuses.delete(&k, v.revision).await {
                Ok(()) | Err(StoreError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        match statuses
            .insert(&key, TaxiiStatusRecord { root, status })
            .await
        {
            Ok(_) | Err(StoreError::AlreadyExists) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

async fn serve(ctx: Ctx, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    match serve_taxii(&ctx, method, uri, headers, body).await {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

async fn serve_taxii(
    ctx: &Ctx,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let mount = ctx.port::<TaxiiMount>()?;
    // No TAXII server here: the API itself answers, in its own problem form, like any route
    // whose resource does not exist. TAXII's error form is for the server's own answers.
    let Some(config) = &mount.config else {
        return Err(
            ApiError::new(ErrorCode::NotFound).detail("TAXII is not configured on this deployment")
        );
    };
    let Some(path) = uri.path().strip_prefix(MOUNT) else {
        return Ok(taxii_error(StatusCode::NOT_FOUND, "Not found", ""));
    };
    let feeds = stix_feeds(ctx).await?;
    let (config, feed_root) = with_feeds(config, &feeds);
    let held: BTreeSet<Permission> = mount
        .named_permissions()
        .into_iter()
        .filter(|p| ctx.holds(*p))
        .collect();
    let auth = ApiTaxiiAuth {
        mount: &mount,
        principal: ctx.principal().id.clone(),
        held,
        feeds: feeds.iter().map(|f| f.id.uuid()).collect(),
    };
    if method == Method::POST
        && let Some((root, coll)) = write_target(path)
        && !auth.feeds.contains(&coll)
        && mount
            .write_permission(root, &coll)
            .is_some_and(|p| auth.held.contains(&p))
    {
        let declared = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("objects").and_then(|o| o.as_array()).map(Vec::len));
        ctx.audit(
            AuditEvent::object("taxii_collection", format!("{root}/{coll}")).detail(json!({
                "objects": declared,
                "bytes": body.len(),
            })),
        )
        .await?;
    }
    let mut recording = Recording::default();
    let target = collection_of(path);
    let feed = target.and_then(|(root, coll)| {
        feeds
            .iter()
            .find(|f| f.id.uuid() == coll && feed_root.as_deref() == Some(root))
    });
    match (feed, target) {
        (Some(feed), Some((root, _))) => {
            // Only a caller who may read it has the feed rendered for it.
            if auth
                .held
                .contains(&mount.read_permission(root, &feed.id.uuid()))
            {
                let fingerprint_type =
                    names::fingerprint_type(ctx, mount.fingerprint_type.as_deref()).await?;
                let rendering = Rendering {
                    producer: &config.title,
                    fingerprint_type: &fingerprint_type,
                    amber_strict_marking: mount.amber_strict_marking.as_deref(),
                    default_tlp: mount.default_tlp,
                };
                fill_from_feed(ctx, &mut recording.store, root, feed, &rendering).await?;
            }
        }
        (None, Some((root, coll))) => {
            let statuses = mount.write.max_statuses;
            fill_written(ctx, &mut recording.store, root, Some(coll), statuses).await?;
        }
        (_, None) => {
            let mut segs = path.trim_start_matches('/').split('/');
            if let (Some(root), Some("status")) = (segs.next(), segs.next()) {
                let statuses = mount.write.max_statuses;
                fill_written(ctx, &mut recording.store, root, None, statuses).await?;
            }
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
    let now = PublishTime::now(ctx.env());
    let resp = handle_request(&config, &mount.write, &mut recording, &auth, &req, now);
    if method == Method::POST && resp.status == 202 {
        // Answered only once stored.
        keep(ctx, recording, mount.write.max_statuses).await?;
        tracing::info!(principal = %auth.principal, path = %crate::error::clip(path, 256), "TAXII objects added");
    }
    // A read refused on a collection is recorded like any refused permission (writes are
    // recorded by the framework, as every failed audited operation).
    if method == Method::GET
        && resp.status == 403
        && let Some((root, coll)) = target
    {
        let _ = ctx.require(mount.read_permission(root, &coll)).await;
    }
    Ok(to_response(resp))
}

async fn serve_get(ctx: Ctx, method: Method, uri: Uri, headers: HeaderMap) -> Response {
    serve(ctx, method, uri, headers, Bytes::new()).await
}

async fn serve_post(
    ctx: Ctx,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    Ok(serve(ctx, Method::POST, uri, headers, body).await)
}
