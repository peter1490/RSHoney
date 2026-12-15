//! TAXII 2.1, server side, as pure request → response functions.
//!
//! An HTTP crate mounts [`handle`] behind its own listener, TLS and authentication; this module
//! never binds a socket. Supported endpoints (read-only):
//!
//! | Path | Resource |
//! |---|---|
//! | `{discovery_path}` (default `/taxii2/`) | Discovery |
//! | `/{root}/` | API root |
//! | `/{root}/collections/` | Collections |
//! | `/{root}/collections/{id}/` | Collection |
//! | `/{root}/collections/{id}/objects/` | Objects envelope (`added_after`, `limit`, `next`, `match[id]`, `match[type]`, `match[version]`) |
//! | `/{root}/collections/{id}/objects/{object-id}/` | One object's versions |
//! | `/{root}/collections/{id}/manifest/` | Manifest |
//!
//! Pagination is keyset-based: `next` names the position after the last object returned, so
//! pages stay consistent while objects are added.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::timestamp::Timestamp;

/// TAXII 2.1 media type.
pub const TAXII_MEDIA_TYPE: &str = "application/taxii+json;version=2.1";
/// STIX 2.1 media type.
pub const STIX_MEDIA_TYPE: &str = "application/stix+json;version=2.1";

/// One collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionConfig {
    /// Collection identifier.
    pub id: Uuid,
    /// Title.
    pub title: String,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
    /// Whether clients may read.
    #[serde(default = "default_true")]
    pub can_read: bool,
}

/// One API root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiRootConfig {
    /// Path segment (`[a-z0-9_-]`).
    pub name: String,
    /// Title.
    pub title: String,
    /// Description.
    #[serde(default)]
    pub description: Option<String>,
    /// Collections.
    pub collections: Vec<CollectionConfig>,
}

/// Server settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaxiiConfig {
    /// Discovery path (default `/taxii2/`).
    #[serde(default = "default_discovery")]
    pub discovery_path: String,
    /// Base URL prepended to API root paths in the discovery response (for example
    /// `https://intel.example.net`). Relative paths are used when absent.
    #[serde(default)]
    pub public_base_url: Option<String>,
    /// Server title.
    pub title: String,
    /// Server description.
    #[serde(default)]
    pub description: Option<String>,
    /// Contact.
    #[serde(default)]
    pub contact: Option<String>,
    /// API roots.
    pub api_roots: Vec<ApiRootConfig>,
    /// Name of the default API root.
    #[serde(default)]
    pub default_root: Option<String>,
    /// Page size when the client gives no `limit`.
    #[serde(default = "default_page")]
    pub default_page_size: usize,
    /// Largest page size.
    #[serde(default = "default_max_page")]
    pub max_page_size: usize,
    /// `max_content_length` advertised by API roots.
    #[serde(default = "default_max_content")]
    pub max_content_length: u64,
}

fn default_true() -> bool {
    true
}
fn default_discovery() -> String {
    "/taxii2/".to_owned()
}
fn default_page() -> usize {
    100
}
fn default_max_page() -> usize {
    1000
}
fn default_max_content() -> u64 {
    10 * 1024 * 1024
}

/// An incoming request, as the HTTP layer saw it.
#[derive(Clone, Copy, Debug)]
pub struct TaxiiRequest<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// Path, without query.
    pub path: &'a str,
    /// Raw query string, without `?`.
    pub query: &'a str,
    /// `Accept` header, if any.
    pub accept: Option<&'a str>,
}

/// The response to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxiiResponse {
    /// HTTP status.
    pub status: u16,
    /// Headers.
    pub headers: Vec<(String, String)>,
    /// Body.
    pub body: Vec<u8>,
}

impl TaxiiResponse {
    /// Header value by case-insensitive name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Body as JSON.
    pub fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

/// One stored STIX object.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredObject {
    /// When the server added it.
    pub date_added: Timestamp,
    /// STIX id.
    pub id: String,
    /// STIX type.
    pub stix_type: String,
    /// Version (`modified`, else `created`, else `date_added`).
    pub version: String,
    /// The object.
    pub object: Value,
}

/// Read access to collection contents.
pub trait TaxiiStore: Send + Sync {
    /// Objects of a collection, sorted by (`date_added`, `id`, `version`). `None` if the
    /// collection has no store.
    fn objects(&self, root: &str, collection: &Uuid) -> Option<&[StoredObject]>;
}

/// An in-memory store.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    collections: BTreeMap<(String, Uuid), Vec<StoredObject>>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds every object of a STIX bundle with the given `date_added`. Returns how many were
    /// added (objects already present with the same id and version are skipped).
    pub fn add_bundle(
        &mut self,
        root: &str,
        collection: Uuid,
        bundle: &[u8],
        date_added: Timestamp,
    ) -> Result<usize, serde_json::Error> {
        let doc: Value = serde_json::from_slice(bundle)?;
        let objects = doc
            .get("objects")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let list = self
            .collections
            .entry((root.to_owned(), collection))
            .or_default();
        let mut added = 0usize;
        for o in objects {
            let Some(id) = o.get("id").and_then(Value::as_str).map(str::to_owned) else {
                continue;
            };
            let stix_type = o
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let declared = o
                .get("modified")
                .or_else(|| o.get("created"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            // An object without `modified` or `created` (a cyber-observable) is immutable: the
            // same id is the same object, whenever it is added again.
            let duplicate = match &declared {
                Some(v) => list.iter().any(|s| s.id == id && &s.version == v),
                None => list.iter().any(|s| s.id == id),
            };
            if duplicate {
                continue;
            }
            let version = declared.unwrap_or_else(|| date_added.to_rfc3339());
            list.push(StoredObject {
                date_added,
                id,
                stix_type,
                version,
                object: o,
            });
            added = added.saturating_add(1);
        }
        list.sort_by(|a, b| {
            (a.date_added, &a.id, &a.version).cmp(&(b.date_added, &b.id, &b.version))
        });
        Ok(added)
    }
}

impl TaxiiStore for MemoryStore {
    fn objects(&self, root: &str, collection: &Uuid) -> Option<&[StoredObject]> {
        self.collections
            .get(&(root.to_owned(), *collection))
            .map(Vec::as_slice)
    }
}

fn respond(status: u16, content_type: &str, body: &Value) -> TaxiiResponse {
    TaxiiResponse {
        status,
        headers: vec![("Content-Type".to_owned(), content_type.to_owned())],
        body: serde_json::to_vec(body).unwrap_or_default(),
    }
}

fn error(status: u16, title: &str, description: &str) -> TaxiiResponse {
    respond(
        status,
        TAXII_MEDIA_TYPE,
        &json!({
            "title": title,
            "description": description,
            "http_status": status.to_string(),
        }),
    )
}

fn accept_ok(accept: Option<&str>) -> bool {
    let Some(a) = accept else { return true };
    a.split(',').any(|part| {
        let p: String = part
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        let p = p.split(";q=").next().unwrap_or("");
        p == "*/*"
            || p == "application/*"
            || p == "application/taxii+json"
            || p == "application/taxii+json;version=2.1"
    })
}

/// Query parameters of an objects or manifest request.
#[derive(Default)]
struct Query {
    added_after: Option<Timestamp>,
    limit: Option<usize>,
    next: Option<(i64, String, String)>,
    ids: Vec<String>,
    types: Vec<String>,
    version: VersionFilter,
}

#[derive(Default, PartialEq, Eq)]
enum VersionFilter {
    #[default]
    Last,
    First,
    All,
}

/// Keyset cursor: the (`date_added`, `id`, `version`) of the last object served. Opaque to
/// clients (hex of `millis|id|version`).
fn encode_next(o: &StoredObject) -> String {
    hex::encode(format!(
        "{}|{}|{}",
        o.date_added.unix_millis(),
        o.id,
        o.version
    ))
}

fn decode_next(s: &str) -> Option<(i64, String, String)> {
    if s.len() > 2048 {
        return None;
    }
    let raw = hex::decode(s).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (ms, rest) = text.split_once('|')?;
    let (id, version) = rest.split_once('|')?;
    Some((ms.parse().ok()?, id.to_owned(), version.to_owned()))
}

fn parse_query(q: &str, cfg: &TaxiiConfig) -> Result<Query, String> {
    if q.len() > 8192 {
        return Err("query too long".into());
    }
    let mut out = Query::default();
    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
        match k.as_ref() {
            "added_after" => {
                out.added_after =
                    Some(Timestamp::parse_rfc3339(&v).map_err(|_| "invalid added_after")?);
            }
            "limit" => {
                let n: usize = v.parse().map_err(|_| "invalid limit")?;
                if n == 0 {
                    return Err("limit must be positive".into());
                }
                out.limit = Some(n.min(cfg.max_page_size));
            }
            "next" => out.next = Some(decode_next(&v).ok_or("invalid next")?),
            "match[id]" => out.ids.extend(v.split(',').map(str::to_owned)),
            "match[type]" => out.types.extend(v.split(',').map(str::to_owned)),
            "match[version]" => {
                out.version = match v.as_ref() {
                    "last" => VersionFilter::Last,
                    "first" => VersionFilter::First,
                    "all" => VersionFilter::All,
                    _ => return Err("match[version] supports last, first, all".into()),
                }
            }
            "match[spec_version]" if v.split(',').any(|s| s != "2.1") => {
                return Err("only spec_version 2.1 is served".into());
            }
            _ => {}
        }
        if out.ids.len() > 1000 || out.types.len() > 100 {
            return Err("too many match values".into());
        }
    }
    Ok(out)
}

/// Selects one page of objects: filters, version selection, keyset pagination.
fn page<'s>(
    objects: &'s [StoredObject],
    q: &Query,
    cfg: &TaxiiConfig,
    forced_id: Option<&str>,
) -> (Vec<&'s StoredObject>, bool) {
    let filtered: Vec<&StoredObject> = objects
        .iter()
        .filter(|o| q.added_after.is_none_or(|t| o.date_added > t))
        .filter(|o| forced_id.is_none_or(|id| o.id == id))
        .filter(|o| q.ids.is_empty() || q.ids.contains(&o.id))
        .filter(|o| q.types.is_empty() || q.types.contains(&o.stix_type))
        .collect();
    let selected: Vec<&StoredObject> = match q.version {
        VersionFilter::All => filtered,
        VersionFilter::Last | VersionFilter::First => {
            let mut best: BTreeMap<&str, &StoredObject> = BTreeMap::new();
            for o in &filtered {
                let replace = match best.get(o.id.as_str()) {
                    None => true,
                    Some(cur) => match q.version {
                        VersionFilter::Last => o.version > cur.version,
                        _ => o.version < cur.version,
                    },
                };
                if replace {
                    best.insert(o.id.as_str(), o);
                }
            }
            filtered
                .into_iter()
                .filter(|o| {
                    best.get(o.id.as_str())
                        .is_some_and(|b| std::ptr::eq(*b, *o))
                })
                .collect()
        }
    };
    let after: Vec<&StoredObject> = match &q.next {
        None => selected,
        Some((ms, id, version)) => selected
            .into_iter()
            .filter(|o| {
                (
                    o.date_added.unix_millis(),
                    o.id.as_str(),
                    o.version.as_str(),
                ) > (*ms, id.as_str(), version.as_str())
            })
            .collect(),
    };
    let limit = q.limit.unwrap_or(cfg.default_page_size).max(1);
    let more = after.len() > limit;
    (after.into_iter().take(limit).collect(), more)
}

fn date_headers(resp: &mut TaxiiResponse, items: &[&StoredObject]) {
    if let (Some(first), Some(last)) = (items.first(), items.last()) {
        resp.headers.push((
            "X-TAXII-Date-Added-First".to_owned(),
            first.date_added.to_rfc3339(),
        ));
        resp.headers.push((
            "X-TAXII-Date-Added-Last".to_owned(),
            last.date_added.to_rfc3339(),
        ));
    }
}

fn collection_json(c: &CollectionConfig) -> Value {
    let mut v = json!({
        "id": c.id.hyphenated().to_string(),
        "title": c.title,
        "can_read": c.can_read,
        "can_write": false,
        "media_types": [STIX_MEDIA_TYPE],
    });
    if let (Some(d), Some(m)) = (&c.description, v.as_object_mut()) {
        m.insert("description".into(), Value::String(d.clone()));
    }
    v
}

/// Handles one request.
pub fn handle(cfg: &TaxiiConfig, store: &dyn TaxiiStore, req: &TaxiiRequest<'_>) -> TaxiiResponse {
    if req.method != "GET" && req.method != "HEAD" {
        let mut r = error(405, "Method not allowed", "this server is read-only");
        r.headers.push(("Allow".to_owned(), "GET, HEAD".to_owned()));
        return r;
    }
    if !accept_ok(req.accept) {
        return error(
            406,
            "Not acceptable",
            "use Accept: application/taxii+json;version=2.1",
        );
    }
    if req.path.len() > 2048 {
        return error(404, "Not found", "");
    }
    let mut resp = route(cfg, store, req);
    if req.method == "HEAD" {
        resp.body.clear();
    }
    resp
}

fn route(cfg: &TaxiiConfig, store: &dyn TaxiiStore, req: &TaxiiRequest<'_>) -> TaxiiResponse {
    if req.path == cfg.discovery_path {
        let base = cfg
            .public_base_url
            .as_deref()
            .unwrap_or("")
            .trim_end_matches('/');
        let roots: Vec<String> = cfg
            .api_roots
            .iter()
            .map(|r| format!("{base}/{}/", r.name))
            .collect();
        let mut d = json!({ "title": cfg.title, "api_roots": roots });
        if let Some(m) = d.as_object_mut() {
            if let Some(x) = &cfg.description {
                m.insert("description".into(), Value::String(x.clone()));
            }
            if let Some(x) = &cfg.contact {
                m.insert("contact".into(), Value::String(x.clone()));
            }
            if let Some(def) = &cfg.default_root {
                m.insert("default".into(), Value::String(format!("{base}/{def}/")));
            }
        }
        return respond(200, TAXII_MEDIA_TYPE, &d);
    }
    let Some(trimmed) = req.path.strip_prefix('/').and_then(|p| p.strip_suffix('/')) else {
        return error(404, "Not found", "TAXII paths end with /");
    };
    let segs: Vec<&str> = trimmed.split('/').collect();
    let Some(root) = segs
        .first()
        .and_then(|name| cfg.api_roots.iter().find(|r| r.name == *name))
    else {
        return error(404, "Not found", "unknown API root");
    };
    let find_coll = |id: &str| {
        Uuid::parse_str(id)
            .ok()
            .and_then(|u| root.collections.iter().find(|c| c.id == u))
    };
    match segs.as_slice() {
        [_] => {
            let mut v = json!({
                "title": root.title,
                "versions": [TAXII_MEDIA_TYPE],
                "max_content_length": cfg.max_content_length,
            });
            if let (Some(d), Some(m)) = (&root.description, v.as_object_mut()) {
                m.insert("description".into(), Value::String(d.clone()));
            }
            respond(200, TAXII_MEDIA_TYPE, &v)
        }
        [_, "collections"] => {
            let list: Vec<Value> = root.collections.iter().map(collection_json).collect();
            respond(200, TAXII_MEDIA_TYPE, &json!({ "collections": list }))
        }
        [_, "collections", id] => match find_coll(id) {
            Some(c) => respond(200, TAXII_MEDIA_TYPE, &collection_json(c)),
            None => error(404, "Not found", "unknown collection"),
        },
        [_, "collections", id, what @ ("objects" | "manifest")] => {
            objects_or_manifest(cfg, store, req, &root.name, find_coll(id), what, None)
        }
        [_, "collections", id, "objects", object_id] => objects_or_manifest(
            cfg,
            store,
            req,
            &root.name,
            find_coll(id),
            "objects",
            Some(object_id),
        ),
        _ => error(404, "Not found", "unknown resource"),
    }
}

fn objects_or_manifest(
    cfg: &TaxiiConfig,
    store: &dyn TaxiiStore,
    req: &TaxiiRequest<'_>,
    root: &str,
    coll: Option<&CollectionConfig>,
    what: &str,
    object_id: Option<&str>,
) -> TaxiiResponse {
    let Some(coll) = coll else {
        return error(404, "Not found", "unknown collection");
    };
    if !coll.can_read {
        return error(403, "Forbidden", "collection is not readable");
    }
    let q = match parse_query(req.query, cfg) {
        Ok(q) => q,
        Err(e) => return error(400, "Bad request", &e),
    };
    let objects = store.objects(root, &coll.id).unwrap_or(&[]);
    let (items, more) = page(objects, &q, cfg, object_id);
    if object_id.is_some() && items.is_empty() && q.next.is_none() {
        return error(404, "Not found", "no such object");
    }
    let mut body = serde_json::Map::new();
    body.insert("more".into(), Value::Bool(more));
    if more && let Some(last) = items.last() {
        body.insert("next".into(), Value::String(encode_next(last)));
    }
    let list: Vec<Value> = if what == "manifest" {
        items
            .iter()
            .map(|o| {
                json!({
                    "id": o.id,
                    "date_added": o.date_added.to_rfc3339(),
                    "version": o.version,
                    "media_type": STIX_MEDIA_TYPE,
                })
            })
            .collect()
    } else {
        items.iter().map(|o| o.object.clone()).collect()
    };
    if !list.is_empty() {
        body.insert("objects".into(), Value::Array(list));
    }
    let mut resp = respond(200, TAXII_MEDIA_TYPE, &Value::Object(body));
    date_headers(&mut resp, &items);
    resp
}
