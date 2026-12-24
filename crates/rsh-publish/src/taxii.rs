//! TAXII 2.1, server side, as pure request → response functions.
//!
//! An HTTP crate mounts [`handle`] (read-only, anonymous: the HTTP layer authenticates) or
//! [`handle_request`] (reads and writes, with authentication and per-collection permissions
//! through a [`TaxiiAuth`] hook) behind its own listener and TLS; this module never binds a
//! socket. Supported endpoints:
//!
//! | Path | Resource |
//! |---|---|
//! | `{discovery_path}` (default `/taxii2/`) | Discovery |
//! | `/{root}/` | API root |
//! | `/{root}/collections/` | Collections |
//! | `/{root}/collections/{id}/` | Collection |
//! | `/{root}/collections/{id}/objects/` | Objects envelope (`added_after`, `limit`, `next`, `match[id]`, `match[type]`, `match[version]`) |
//! | `/{root}/collections/{id}/objects/{object-id}/` | One object (`added_after`, `limit`, `next`, `match[version]`) |
//! | `/{root}/collections/{id}/objects/{object-id}/versions/` | The versions of one object |
//! | `/{root}/collections/{id}/manifest/` | Manifest |
//! | `POST /{root}/collections/{id}/objects/` | Add objects (envelope), [`handle_request`] only; answers `202` with a status resource |
//! | `DELETE /{root}/collections/{id}/objects/{object-id}/` | Delete an object, or the versions `match[version]` names, [`handle_request`] only; needs both read and write |
//! | `/{root}/status/{status-id}/` | Status of an earlier POST, for the principal that made it |
//!
//! `match[version]` takes `first`, `last` (the default), `all` or the versions themselves,
//! several with commas. A `DELETE` without it removes every version of the object: after a
//! successful delete a fetch of the object must not find it (TAXII 2.1 §5.7). The reference
//! server medallion 3.0.0 removes only the latest version then.
//!
//! Pagination is keyset-based: `next` names the position after the last object returned, so
//! pages stay consistent while objects are added.
//!
//! Writes are processed synchronously: the status is `complete` when the `202` is sent. Every
//! posted object is validated (`type`, `id` = `type--uuid`, `spec_version` 2.1 when present,
//! RFC 3339 `created` / `modified`, size); invalid ones are reported as failures with a
//! reason, valid ones are stored (an id and version already stored is a success, not a
//! duplicate). Request, object, collection and status sizes are bounded by
//! [`TaxiiWriteConfig`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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

    /// A status resource of an API root (stores without writes have none).
    fn status(&self, root: &str, id: &Uuid) -> Option<TaxiiStatus> {
        let _ = (root, id);
        None
    }
}

/// Write access to collection contents, for [`handle_request`].
pub trait TaxiiWriteStore: TaxiiStore {
    /// Stores validated objects of one request in a collection, all with the same
    /// `date_added`, keeping the collection sorted. For each object, in order: `Ok(true)` when
    /// added, `Ok(false)` when that id and version were already stored, `Err(reason)` when it
    /// was refused (for example the collection is full: at most `max_objects` objects).
    fn add_objects(
        &mut self,
        root: &str,
        collection: &Uuid,
        objects: Vec<StoredObject>,
        max_objects: usize,
    ) -> Vec<Result<bool, String>>;

    /// Records a status resource, keeping at most `max_statuses` per API root (oldest first
    /// out).
    fn put_status(&mut self, root: &str, status: TaxiiStatus, max_statuses: usize);

    /// A number never returned before by this store (status identifiers derive from it).
    fn next_sequence(&mut self) -> u64;

    /// Removes the objects of a collection with these (`id`, `version`) pairs, as
    /// [`TaxiiStore::objects`] gives them, and returns how many were removed. `None` (the
    /// default) for a store that does not delete: the request is answered `405`.
    fn delete_objects(
        &mut self,
        root: &str,
        collection: &Uuid,
        versions: &[(String, String)],
    ) -> Option<usize> {
        let _ = (root, collection, versions);
        None
    }
}

/// An in-memory store.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    collections: BTreeMap<(String, Uuid), Vec<StoredObject>>,
    /// (`id`, `version`) of every stored object, per collection.
    index: BTreeMap<(String, Uuid), BTreeSet<(String, String)>>,
    statuses: BTreeMap<(String, Uuid), TaxiiStatus>,
    status_order: BTreeMap<String, VecDeque<Uuid>>,
    sequence: u64,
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
        let stored: Vec<StoredObject> = objects
            .into_iter()
            .filter_map(|o| {
                let id = o.get("id").and_then(Value::as_str)?.to_owned();
                let stix_type = o
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let declared = declared_version(&o);
                Some(StoredObject {
                    date_added,
                    id,
                    stix_type,
                    // Marked immutable (no declared version) by an empty version until stored.
                    version: declared.unwrap_or_default(),
                    object: o,
                })
            })
            .collect();
        let added = self
            .insert(root, collection, stored, usize::MAX)
            .into_iter()
            .filter(|r| matches!(r, Ok(true)))
            .count();
        Ok(added)
    }

    fn insert(
        &mut self,
        root: &str,
        collection: Uuid,
        objects: Vec<StoredObject>,
        max_objects: usize,
    ) -> Vec<Result<bool, String>> {
        let key = (root.to_owned(), collection);
        let list = self.collections.entry(key.clone()).or_default();
        let index = self.index.entry(key).or_default();
        let mut out = Vec::with_capacity(objects.len());
        let mut unsorted = false;
        for mut o in objects {
            // An object without `modified` or `created` (a cyber-observable) is immutable: the
            // same id is the same object, whenever it is added again.
            let duplicate = if o.version.is_empty() {
                index
                    .range((o.id.clone(), String::new())..)
                    .next()
                    .is_some_and(|(id, _)| *id == o.id)
            } else {
                index.contains(&(o.id.clone(), canonical_version(&o.version)))
            };
            if duplicate {
                out.push(Ok(false));
                continue;
            }
            if list.len() >= max_objects {
                out.push(Err("the collection is full".to_owned()));
                continue;
            }
            if o.version.is_empty() {
                o.version = o.date_added.to_rfc3339();
            }
            if let Some(last) = list.last()
                && (last.date_added, &last.id, &last.version) > (o.date_added, &o.id, &o.version)
            {
                unsorted = true;
            }
            index.insert((o.id.clone(), canonical_version(&o.version)));
            list.push(o);
            out.push(Ok(true));
        }
        if unsorted {
            list.sort_by(|a, b| {
                (a.date_added, &a.id, &a.version).cmp(&(b.date_added, &b.id, &b.version))
            });
        }
        out
    }
}

/// A version as it is compared: the time to the second, then the decimals without trailing
/// zeros, so that `…:01Z` and `…:01.000Z` are one version and `…:01Z` is before `…:01.5Z`.
/// Something that is not such a timestamp is compared as it is written.
fn version_key(v: &str) -> (&str, &str) {
    let Some(body) = v.strip_suffix('Z') else {
        return (v, "");
    };
    match body.split_once('.') {
        Some((seconds, fraction)) if fraction.bytes().all(|b| b.is_ascii_digit()) => {
            (seconds, fraction.trim_end_matches('0'))
        }
        Some(_) => (v, ""),
        None => (body, ""),
    }
}

fn canonical_version(v: &str) -> String {
    let (seconds, fraction) = version_key(v);
    format!("{seconds}.{fraction}")
}

/// `modified`, else `created`, as declared by the object.
fn declared_version(o: &Value) -> Option<String> {
    o.get("modified")
        .or_else(|| o.get("created"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

impl TaxiiStore for MemoryStore {
    fn objects(&self, root: &str, collection: &Uuid) -> Option<&[StoredObject]> {
        self.collections
            .get(&(root.to_owned(), *collection))
            .map(Vec::as_slice)
    }

    fn status(&self, root: &str, id: &Uuid) -> Option<TaxiiStatus> {
        self.statuses.get(&(root.to_owned(), *id)).cloned()
    }
}

impl TaxiiWriteStore for MemoryStore {
    fn add_objects(
        &mut self,
        root: &str,
        collection: &Uuid,
        objects: Vec<StoredObject>,
        max_objects: usize,
    ) -> Vec<Result<bool, String>> {
        self.insert(root, *collection, objects, max_objects)
    }

    fn put_status(&mut self, root: &str, status: TaxiiStatus, max_statuses: usize) {
        let order = self.status_order.entry(root.to_owned()).or_default();
        let id = status.id;
        if self
            .statuses
            .insert((root.to_owned(), id), status)
            .is_none()
        {
            order.push_back(id);
        }
        while order.len() > max_statuses.max(1) {
            let Some(old) = order.pop_front() else { break };
            self.statuses.remove(&(root.to_owned(), old));
        }
    }

    fn next_sequence(&mut self) -> u64 {
        self.sequence = self.sequence.wrapping_add(1);
        self.sequence
    }

    fn delete_objects(
        &mut self,
        root: &str,
        collection: &Uuid,
        versions: &[(String, String)],
    ) -> Option<usize> {
        let key = (root.to_owned(), *collection);
        let doomed: BTreeSet<(&str, &str)> = versions
            .iter()
            .map(|(id, v)| (id.as_str(), v.as_str()))
            .collect();
        let Some(list) = self.collections.get_mut(&key) else {
            return Some(0);
        };
        let before = list.len();
        list.retain(|o| !doomed.contains(&(o.id.as_str(), o.version.as_str())));
        if let Some(index) = self.index.get_mut(&key) {
            for (id, v) in versions {
                index.remove(&(id.clone(), canonical_version(v)));
            }
        }
        Some(before.saturating_sub(list.len()))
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

/// Query parameters of an objects, versions or manifest request.
#[derive(Default)]
struct Query {
    added_after: Option<Timestamp>,
    limit: Option<usize>,
    next: Option<(i64, String, String)>,
    ids: Vec<String>,
    types: Vec<String>,
    version: VersionFilter,
    spec_versions: Vec<String>,
    /// The names of the parameters given.
    seen: BTreeSet<String>,
}

/// What `match[version]` asks for. Nothing at all means the latest version.
#[derive(Default)]
struct VersionFilter {
    all: bool,
    first: bool,
    last: bool,
    /// Versions named, as [`canonical_version`] writes them.
    named: BTreeSet<String>,
}

impl VersionFilter {
    fn parse(value: &str) -> Result<Self, &'static str> {
        const BAD: &str = "match[version] takes first, last, all or timestamps, each once";
        let mut out = Self::default();
        for (n, v) in value.split(',').enumerate() {
            if n >= MAX_NAMED_VERSIONS {
                return Err("too many match values");
            }
            let new = match v {
                "all" => !std::mem::replace(&mut out.all, true),
                "first" => !std::mem::replace(&mut out.first, true),
                "last" => !std::mem::replace(&mut out.last, true),
                _ if v.len() <= 64 && Timestamp::parse_rfc3339(v).is_ok() => {
                    out.named.insert(canonical_version(v))
                }
                _ => false,
            };
            if !new {
                return Err(BAD);
            }
        }
        if out.all && (out.first || out.last || !out.named.is_empty()) {
            return Err("match[version]=all takes no other value");
        }
        Ok(out)
    }

    /// Whether only particular versions are asked for.
    fn only_named(&self) -> bool {
        !self.all && !self.first && !self.last && !self.named.is_empty()
    }

    /// The objects asked for, in their order.
    fn select<'s>(&self, objects: Vec<&'s StoredObject>) -> Vec<&'s StoredObject> {
        if self.all {
            return objects;
        }
        let latest = self.last || (!self.first && self.named.is_empty());
        let mut firsts: BTreeMap<&str, &StoredObject> = BTreeMap::new();
        let mut lasts: BTreeMap<&str, &StoredObject> = BTreeMap::new();
        for o in &objects {
            let key = version_key(&o.version);
            firsts
                .entry(o.id.as_str())
                .and_modify(|cur| {
                    if key < version_key(&cur.version) {
                        *cur = o;
                    }
                })
                .or_insert(o);
            lasts
                .entry(o.id.as_str())
                .and_modify(|cur| {
                    if key > version_key(&cur.version) {
                        *cur = o;
                    }
                })
                .or_insert(o);
        }
        let is = |map: &BTreeMap<&str, &StoredObject>, o: &StoredObject| {
            map.get(o.id.as_str()).is_some_and(|x| std::ptr::eq(*x, o))
        };
        objects
            .into_iter()
            .filter(|o| {
                (self.first && is(&firsts, o))
                    || (latest && is(&lasts, o))
                    || (!self.named.is_empty()
                        && self.named.contains(&canonical_version(&o.version)))
            })
            .collect()
    }
}

/// Most values of one `match` parameter.
const MAX_NAMED_VERSIONS: usize = 1000;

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
        let known = matches!(
            k.as_ref(),
            "added_after"
                | "limit"
                | "next"
                | "match[id]"
                | "match[type]"
                | "match[version]"
                | "match[spec_version]"
        );
        // TAXII 2.1 §3.4: each may be given once.
        if known && !out.seen.insert(k.as_ref().to_owned()) {
            return Err(format!("{k} is given twice"));
        }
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
            "match[version]" => out.version = VersionFilter::parse(&v)?,
            "match[spec_version]" => {
                out.spec_versions.extend(v.split(',').map(str::to_owned));
            }
            _ => {}
        }
        if out.ids.len() > 1000 || out.types.len() > 100 || out.spec_versions.len() > 100 {
            return Err("too many match values".into());
        }
    }
    Ok(out)
}

/// The STIX specification version of an object; one without the property is a 2.1 object.
fn spec_version(o: &StoredObject) -> &str {
    o.object
        .get("spec_version")
        .and_then(Value::as_str)
        .unwrap_or("2.1")
}

/// The objects a query matches, before pagination.
fn select<'s>(
    objects: &'s [StoredObject],
    q: &Query,
    forced_id: Option<&str>,
) -> Vec<&'s StoredObject> {
    let filtered: Vec<&StoredObject> = objects
        .iter()
        .filter(|o| q.added_after.is_none_or(|t| o.date_added > t))
        .filter(|o| forced_id.is_none_or(|id| o.id == id))
        .filter(|o| q.ids.is_empty() || q.ids.contains(&o.id))
        .filter(|o| q.types.is_empty() || q.types.contains(&o.stix_type))
        .filter(|o| {
            q.spec_versions.is_empty() || q.spec_versions.iter().any(|v| v == spec_version(o))
        })
        .collect();
    q.version.select(filtered)
}

/// Selects one page of objects: filters, version selection, keyset pagination.
fn page<'s>(
    objects: &'s [StoredObject],
    q: &Query,
    cfg: &TaxiiConfig,
    forced_id: Option<&str>,
) -> (Vec<&'s StoredObject>, bool) {
    let selected = select(objects, q, forced_id);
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
            first.date_added.to_rfc3339_micros(),
        ));
        resp.headers.push((
            "X-TAXII-Date-Added-Last".to_owned(),
            last.date_added.to_rfc3339_micros(),
        ));
    }
}

fn collection_json(c: &CollectionConfig, (can_read, can_write): (bool, bool)) -> Value {
    let mut v = json!({
        "id": c.id.hyphenated().to_string(),
        "title": c.title,
        "can_read": can_read,
        "can_write": can_write,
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
    let access = |_: &str, c: &CollectionConfig| (c.can_read, false);
    let mut resp = route(cfg, store, req, &access, None);
    if req.method == "HEAD" {
        resp.body.clear();
    }
    resp
}

/// Effective (`can_read`, `can_write`) of a collection of an API root.
type Access<'a> = dyn Fn(&str, &CollectionConfig) -> (bool, bool) + 'a;

fn route(
    cfg: &TaxiiConfig,
    store: &dyn TaxiiStore,
    req: &TaxiiRequest<'_>,
    access: &Access<'_>,
    principal: Option<&TaxiiPrincipal>,
) -> TaxiiResponse {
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
            let list: Vec<Value> = root
                .collections
                .iter()
                .map(|c| collection_json(c, access(&root.name, c)))
                .collect();
            respond(200, TAXII_MEDIA_TYPE, &json!({ "collections": list }))
        }
        [_, "collections", id] => match find_coll(id) {
            Some(c) => respond(
                200,
                TAXII_MEDIA_TYPE,
                &collection_json(c, access(&root.name, c)),
            ),
            None => error(404, "Not found", "unknown collection"),
        },
        [_, "collections", id, what @ ("objects" | "manifest")] => {
            let coll = find_coll(id);
            let readable = coll.is_some_and(|c| access(&root.name, c).0);
            objects_or_manifest(cfg, store, req, &root.name, coll, readable, what, None)
        }
        [_, "collections", id, "objects", object_id] => {
            let coll = find_coll(id);
            let readable = coll.is_some_and(|c| access(&root.name, c).0);
            objects_or_manifest(
                cfg,
                store,
                req,
                &root.name,
                coll,
                readable,
                "objects",
                Some(object_id),
            )
        }
        [_, "collections", id, "objects", object_id, "versions"] => {
            let coll = find_coll(id);
            let readable = coll.is_some_and(|c| access(&root.name, c).0);
            objects_or_manifest(
                cfg,
                store,
                req,
                &root.name,
                coll,
                readable,
                "versions",
                Some(object_id),
            )
        }
        [_, "status", sid] => {
            let found = Uuid::parse_str(sid)
                .ok()
                .and_then(|u| store.status(&root.name, &u))
                .filter(|st| principal.is_some_and(|p| p.name == st.owner));
            match found {
                Some(st) => respond(200, TAXII_MEDIA_TYPE, &st.to_json()),
                None => error(404, "Not found", "unknown status"),
            }
        }
        _ => error(404, "Not found", "unknown resource"),
    }
}

#[allow(clippy::too_many_arguments)]
fn objects_or_manifest(
    cfg: &TaxiiConfig,
    store: &dyn TaxiiStore,
    req: &TaxiiRequest<'_>,
    root: &str,
    coll: Option<&CollectionConfig>,
    readable: bool,
    what: &str,
    object_id: Option<&str>,
) -> TaxiiResponse {
    let Some(coll) = coll else {
        return error(404, "Not found", "unknown collection");
    };
    if !readable {
        return error(403, "Forbidden", "collection is not readable");
    }
    let mut q = match parse_query(req.query, cfg) {
        Ok(q) => q,
        Err(e) => return error(400, "Bad request", &e),
    };
    let objects = store.objects(root, &coll.id).unwrap_or(&[]);
    if let Some(id) = object_id {
        // An object that is not in the collection is not found. One that the filters leave
        // out is an empty result, unless only versions were asked for that it does not have.
        let mut versions = objects.iter().filter(|o| o.id == id).peekable();
        let exists = versions.peek().is_some();
        let named = q.version.only_named()
            && !versions.any(|o| q.version.named.contains(&canonical_version(&o.version)));
        if !exists || named {
            return error(404, "Not found", "no such object");
        }
    }
    if what == "versions" {
        // Every version is listed: `match[version]` does not apply here.
        q.version = VersionFilter {
            all: true,
            ..VersionFilter::default()
        };
    }
    let (items, more) = page(objects, &q, cfg, object_id);
    let mut body = serde_json::Map::new();
    let (key, list): (&str, Vec<Value>) = match what {
        "manifest" => (
            "objects",
            items
                .iter()
                .map(|o| {
                    json!({
                        "id": o.id,
                        "date_added": o.date_added.to_rfc3339_micros(),
                        "version": o.version,
                        "media_type": STIX_MEDIA_TYPE,
                    })
                })
                .collect(),
        ),
        "versions" => (
            "versions",
            items
                .iter()
                .map(|o| Value::String(o.version.clone()))
                .collect(),
        ),
        _ => ("objects", items.iter().map(|o| o.object.clone()).collect()),
    };
    // An empty manifest is an empty object (§5.3.1); the others may say there is no more.
    if !(list.is_empty() && what == "manifest") {
        body.insert("more".into(), Value::Bool(more));
    }
    if more && let Some(last) = items.last() {
        body.insert("next".into(), Value::String(encode_next(last)));
    }
    if !list.is_empty() {
        body.insert(key.into(), Value::Array(list));
    }
    let mut resp = respond(200, TAXII_MEDIA_TYPE, &Value::Object(body));
    date_headers(&mut resp, &items);
    resp
}

// ---------------------------------------------------------------------------------------------
// Writes, statuses and authentication

/// Namespace of status identifiers (UUID v5).
pub const TAXII_STATUS_NAMESPACE: Uuid = Uuid::from_u128(0x6f1c_2b7e_93d4_4c8a_b5e2_0d7f_31a9_c4e6);

/// Limits of the write side.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TaxiiWriteConfig {
    /// Most objects in one POST (more: `413`).
    pub max_objects_per_request: usize,
    /// Largest object, bytes of its JSON (larger: a failure for that object).
    pub max_object_bytes: usize,
    /// Most objects stored per collection (beyond: failures).
    pub max_objects_per_collection: usize,
    /// Status resources kept per API root.
    pub max_statuses: usize,
    /// Success and failure details kept in one status (counts stay exact).
    pub max_status_details: usize,
}

impl Default for TaxiiWriteConfig {
    fn default() -> Self {
        Self {
            max_objects_per_request: 1_000,
            max_object_bytes: 1024 * 1024,
            max_objects_per_collection: 1_000_000,
            max_statuses: 10_000,
            max_status_details: 1_000,
        }
    }
}

/// An authenticated client.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TaxiiPrincipal {
    /// Name (recorded as the owner of the statuses it creates).
    pub name: String,
}

/// Authentication and authorisation hook of [`handle_request`].
pub trait TaxiiAuth: Send + Sync {
    /// The principal for a request's `Authorization` header, or `None` (answered `401`).
    fn authenticate(&self, authorization: Option<&str>) -> Option<TaxiiPrincipal>;

    /// Whether `who` may read `collection` of `root` (also requires the collection's own
    /// `can_read`).
    fn can_read(&self, who: &TaxiiPrincipal, root: &str, collection: &CollectionConfig) -> bool {
        let _ = (who, root, collection);
        true
    }

    /// Whether `who` may add objects to `collection` of `root`. Default: no one.
    fn can_write(&self, who: &TaxiiPrincipal, root: &str, collection: &CollectionConfig) -> bool {
        let _ = (who, root, collection);
        false
    }

    /// `WWW-Authenticate` value of a `401`.
    fn challenge(&self) -> String {
        "Bearer realm=\"taxii\"".to_owned()
    }
}

/// Anonymous read of the readable collections, no writes: what [`handle`] serves.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenReadAccess;

impl TaxiiAuth for OpenReadAccess {
    fn authenticate(&self, _: Option<&str>) -> Option<TaxiiPrincipal> {
        Some(TaxiiPrincipal {
            name: "anonymous".to_owned(),
        })
    }
}

fn default_realm() -> String {
    "taxii".to_owned()
}

/// One client of a [`TokenAuth`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenPrincipalConfig {
    /// Name (also the user name for HTTP Basic).
    pub name: String,
    /// Hex SHA-256 of the client's token (Bearer) or password (Basic). The clear token is
    /// never configured.
    pub token_sha256: String,
    /// Collections it may read: `*`, `{root}/*` or `{root}/{collection id}`.
    #[serde(default)]
    pub read: Vec<String>,
    /// Collections it may write, same forms.
    #[serde(default)]
    pub write: Vec<String>,
}

/// Configuration of a [`TokenAuth`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenAuthConfig {
    /// Realm of the `WWW-Authenticate` challenge.
    #[serde(default = "default_realm")]
    pub realm: String,
    /// Clients.
    pub principals: Vec<TokenPrincipalConfig>,
}

#[derive(Clone, Debug)]
enum Grant {
    All,
    Root(String),
    Collection(String, Uuid),
}

impl Grant {
    fn parse(s: &str) -> Result<Self, String> {
        if s == "*" {
            return Ok(Grant::All);
        }
        let (root, coll) = s
            .split_once('/')
            .ok_or_else(|| format!("grant {s:?}: use *, root/* or root/collection-id"))?;
        if root.is_empty() {
            return Err(format!("grant {s:?}: empty API root"));
        }
        if coll == "*" {
            return Ok(Grant::Root(root.to_owned()));
        }
        let id =
            Uuid::parse_str(coll).map_err(|_| format!("grant {s:?}: invalid collection id"))?;
        Ok(Grant::Collection(root.to_owned(), id))
    }

    fn allows(&self, root: &str, coll: &Uuid) -> bool {
        match self {
            Grant::All => true,
            Grant::Root(r) => r == root,
            Grant::Collection(r, c) => r == root && c == coll,
        }
    }
}

#[derive(Clone, Debug)]
struct TokenPrincipal {
    name: String,
    digest: [u8; 32],
    read: Vec<Grant>,
    write: Vec<Grant>,
}

/// Bearer-token (and HTTP Basic) authentication with per-collection grants. Tokens are
/// compared as SHA-256 digests in constant time.
#[derive(Clone)]
pub struct TokenAuth {
    realm: String,
    principals: Vec<TokenPrincipal>,
}

impl std::fmt::Debug for TokenAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenAuth")
            .field("realm", &self.realm)
            .field(
                "principals",
                &self.principals.iter().map(|p| &p.name).collect::<Vec<_>>(),
            )
            .finish()
    }
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

impl TokenAuth {
    /// Validates a configuration.
    pub fn new(cfg: &TokenAuthConfig) -> Result<Self, String> {
        if cfg.realm.is_empty()
            || cfg.realm.len() > 64
            || !cfg
                .realm
                .chars()
                .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
        {
            return Err("realm must be 1 to 64 printable characters without quotes".into());
        }
        let mut principals = Vec::with_capacity(cfg.principals.len());
        let mut names = BTreeSet::new();
        for p in &cfg.principals {
            if p.name.is_empty() || p.name.len() > 128 || p.name.contains(':') {
                return Err(format!("principal name {:?} is invalid", p.name));
            }
            if !names.insert(p.name.clone()) {
                return Err(format!("principal {:?} is declared twice", p.name));
            }
            let raw = hex::decode(p.token_sha256.trim())
                .map_err(|_| format!("principal {:?}: token_sha256 is not hex", p.name))?;
            let digest: [u8; 32] = raw
                .try_into()
                .map_err(|_| format!("principal {:?}: token_sha256 is not 32 bytes", p.name))?;
            let grants = |v: &[String]| {
                v.iter()
                    .map(|g| Grant::parse(g))
                    .collect::<Result<Vec<_>, _>>()
            };
            principals.push(TokenPrincipal {
                name: p.name.clone(),
                digest,
                read: grants(&p.read)?,
                write: grants(&p.write)?,
            });
        }
        Ok(Self {
            realm: cfg.realm.clone(),
            principals,
        })
    }

    /// Hex SHA-256 of a token, for the configuration.
    pub fn token_digest(token: &str) -> String {
        hex::encode(Sha256::digest(token.as_bytes()))
    }

    fn find(&self, name: Option<&str>, secret: &[u8]) -> Option<&TokenPrincipal> {
        let digest: [u8; 32] = Sha256::digest(secret).into();
        // Every entry is compared, whatever matches, so timing does not reveal which.
        let mut found = None;
        for p in &self.principals {
            let ok = ct_eq(&p.digest, &digest) && name.is_none_or(|n| n == p.name);
            if ok && found.is_none() {
                found = Some(p);
            }
        }
        found
    }

    fn principal(&self, who: &TaxiiPrincipal) -> Option<&TokenPrincipal> {
        self.principals.iter().find(|p| p.name == who.name)
    }
}

impl TaxiiAuth for TokenAuth {
    fn authenticate(&self, authorization: Option<&str>) -> Option<TaxiiPrincipal> {
        let h = authorization?.trim();
        if h.len() > 4096 {
            return None;
        }
        let (scheme, value) = h.split_once(' ')?;
        let value = value.trim();
        let p = if scheme.eq_ignore_ascii_case("bearer") {
            self.find(None, value.as_bytes())?
        } else if scheme.eq_ignore_ascii_case("basic") {
            use base64::Engine as _;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(value)
                .ok()?;
            let text = String::from_utf8(raw).ok()?;
            let (user, pass) = text.split_once(':')?;
            self.find(Some(user), pass.as_bytes())?
        } else {
            return None;
        };
        Some(TaxiiPrincipal {
            name: p.name.clone(),
        })
    }

    fn can_read(&self, who: &TaxiiPrincipal, root: &str, c: &CollectionConfig) -> bool {
        self.principal(who)
            .is_some_and(|p| p.read.iter().any(|g| g.allows(root, &c.id)))
    }

    fn can_write(&self, who: &TaxiiPrincipal, root: &str, c: &CollectionConfig) -> bool {
        self.principal(who)
            .is_some_and(|p| p.write.iter().any(|g| g.allows(root, &c.id)))
    }

    fn challenge(&self) -> String {
        format!(
            "Bearer realm=\"{}\", Basic realm=\"{}\"",
            self.realm, self.realm
        )
    }
}

/// One object in a status resource.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusDetail {
    /// Object id (as posted, cut to 300 characters).
    pub id: String,
    /// Object version.
    pub version: String,
    /// Why it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// A status resource: the outcome of one POST.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxiiStatus {
    /// Identifier.
    pub id: Uuid,
    /// Principal that made the request (only it can read the status).
    pub owner: String,
    /// Collection written.
    pub collection: Uuid,
    /// When the request was processed.
    pub request_timestamp: Timestamp,
    /// Objects in the request.
    pub total_count: u64,
    /// Objects stored (or already stored).
    pub success_count: u64,
    /// Objects refused.
    pub failure_count: u64,
    /// Successes (at most `max_status_details`).
    pub successes: Vec<StatusDetail>,
    /// Failures (at most `max_status_details`).
    pub failures: Vec<StatusDetail>,
}

impl TaxiiStatus {
    /// The TAXII 2.1 status resource.
    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "id": self.id.hyphenated().to_string(),
            "status": "complete",
            "request_timestamp": self.request_timestamp.to_rfc3339_micros(),
            "total_count": self.total_count,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "pending_count": 0,
        });
        if let Some(m) = v.as_object_mut() {
            if !self.successes.is_empty() {
                m.insert(
                    "successes".into(),
                    serde_json::to_value(&self.successes).unwrap_or(Value::Null),
                );
            }
            if !self.failures.is_empty() {
                m.insert(
                    "failures".into(),
                    serde_json::to_value(&self.failures).unwrap_or(Value::Null),
                );
            }
        }
        v
    }
}

/// An incoming request with what the write side and authentication need.
#[derive(Clone, Copy, Debug)]
pub struct TaxiiHttpRequest<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// Path, without query.
    pub path: &'a str,
    /// Raw query string, without `?`.
    pub query: &'a str,
    /// `Accept` header, if any.
    pub accept: Option<&'a str>,
    /// `Content-Type` header, if any.
    pub content_type: Option<&'a str>,
    /// `Authorization` header, if any.
    pub authorization: Option<&'a str>,
    /// Request body (POST).
    pub body: &'a [u8],
}

fn content_type_ok(ct: Option<&str>) -> bool {
    let Some(ct) = ct else { return false };
    let p: String = ct
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    p == "application/taxii+json;version=2.1" || p == "application/taxii+json"
}

fn valid_type(t: &str) -> bool {
    (3..=250).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !t.starts_with('-')
        && !t.ends_with('-')
        && !t.contains("--")
}

fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Validates one posted object; `Ok` is the object to store.
fn validate_object(
    o: Value,
    date_added: Timestamp,
    wcfg: &TaxiiWriteConfig,
) -> Result<StoredObject, (String, String, String)> {
    let id = o.get("id").and_then(Value::as_str).map(|s| cut(s, 300));
    let version = declared_version(&o).map(|s| cut(&s, 64));
    let fail = |msg: &str| {
        (
            id.clone().unwrap_or_default(),
            version.clone().unwrap_or_default(),
            msg.to_owned(),
        )
    };
    if !o.is_object() {
        return Err(fail("not a JSON object"));
    }
    let Some(stix_type) = o.get("type").and_then(Value::as_str) else {
        return Err(fail("missing type"));
    };
    if !valid_type(stix_type) {
        return Err(fail("invalid type"));
    }
    let Some(id_str) = o.get("id").and_then(Value::as_str) else {
        return Err(fail("missing id"));
    };
    let valid_id = id_str
        .strip_prefix(stix_type)
        .and_then(|r| r.strip_prefix("--"))
        .is_some_and(|u| u.len() == 36 && Uuid::parse_str(u).is_ok());
    if !valid_id {
        return Err(fail("id is not type--uuid"));
    }
    match o.get("spec_version") {
        None => {}
        Some(Value::String(v)) if v == "2.1" => {}
        Some(_) => return Err(fail("only spec_version 2.1 is accepted")),
    }
    for field in ["created", "modified"] {
        if let Some(v) = o.get(field)
            && v.as_str()
                .is_none_or(|s| s.len() > 64 || Timestamp::parse_rfc3339(s).is_err())
        {
            return Err(fail(&format!("{field} is not an RFC 3339 timestamp")));
        }
    }
    let size = serde_json::to_vec(&o)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if size > wcfg.max_object_bytes {
        return Err(fail("object too large"));
    }
    Ok(StoredObject {
        date_added,
        id: id_str.to_owned(),
        stix_type: stix_type.to_owned(),
        version: declared_version(&o).unwrap_or_default(),
        object: o,
    })
}

/// Handles one request with authentication, per-collection permissions and the write side.
///
/// GET and HEAD behave as [`handle`] for the collections `auth` lets the principal read; POST
/// to a collection's `objects/` adds objects when `auth` lets it write; `status/{id}/` serves
/// the principal's own statuses. Unauthenticated requests get `401` with the hook's challenge.
pub fn handle_request(
    cfg: &TaxiiConfig,
    wcfg: &TaxiiWriteConfig,
    store: &mut dyn TaxiiWriteStore,
    auth: &dyn TaxiiAuth,
    req: &TaxiiHttpRequest<'_>,
    now: Timestamp,
) -> TaxiiResponse {
    let Some(principal) = auth.authenticate(req.authorization) else {
        let mut r = error(401, "Unauthorized", "authentication required");
        r.headers
            .push(("WWW-Authenticate".to_owned(), auth.challenge()));
        return r;
    };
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
    let access = |root: &str, c: &CollectionConfig| {
        (
            c.can_read && auth.can_read(&principal, root, c),
            auth.can_write(&principal, root, c),
        )
    };
    match req.method {
        "GET" | "HEAD" => {
            let read = TaxiiRequest {
                method: req.method,
                path: req.path,
                query: req.query,
                accept: req.accept,
            };
            let mut resp = route(cfg, &*store, &read, &access, Some(&principal));
            if req.method == "HEAD" {
                resp.body.clear();
            }
            resp
        }
        "POST" => post_objects(cfg, wcfg, store, &access, &principal, req, now),
        "DELETE" => delete_object(cfg, store, &access, req),
        _ => {
            let mut r = error(405, "Method not allowed", "use GET, HEAD, POST or DELETE");
            r.headers
                .push(("Allow".to_owned(), "GET, HEAD, POST, DELETE".to_owned()));
            r
        }
    }
}

fn not_allowed(allow: &str, why: &str) -> TaxiiResponse {
    let mut r = error(405, "Method not allowed", why);
    r.headers.push(("Allow".to_owned(), allow.to_owned()));
    r
}

/// `DELETE /{root}/collections/{id}/objects/{object-id}/` (TAXII 2.1 §5.7).
fn delete_object(
    cfg: &TaxiiConfig,
    store: &mut dyn TaxiiWriteStore,
    access: &Access<'_>,
    req: &TaxiiHttpRequest<'_>,
) -> TaxiiResponse {
    let segs: Vec<&str> = req
        .path
        .strip_prefix('/')
        .and_then(|p| p.strip_suffix('/'))
        .map(|p| p.split('/').collect())
        .unwrap_or_default();
    let [root, "collections", id, "objects", object_id] = segs.as_slice() else {
        return not_allowed("GET, HEAD", "DELETE only an object of a collection");
    };
    let Some(root) = cfg.api_roots.iter().find(|r| r.name == *root) else {
        return error(404, "Not found", "unknown API root");
    };
    let Some(coll) = Uuid::parse_str(id)
        .ok()
        .and_then(|u| root.collections.iter().find(|c| c.id == u))
    else {
        return error(404, "Not found", "unknown collection");
    };
    // Deleting needs both; a collection the principal can do nothing with is not shown.
    match access(&root.name, coll) {
        (true, true) => {}
        (false, false) => return error(404, "Not found", "unknown collection"),
        _ => return error(403, "Forbidden", "deleting needs read and write"),
    }
    let q = match parse_query(req.query, cfg) {
        Ok(q) => q,
        Err(e) => return error(400, "Bad request", &e),
    };
    // A filter that is not applied would delete more than was asked for.
    if q.seen
        .iter()
        .any(|k| k != "match[version]" && k != "match[spec_version]")
    {
        return error(
            400,
            "Bad request",
            "only match[version] and match[spec_version] apply to DELETE",
        );
    }
    let mut q = q;
    if !q.seen.contains("match[version]") {
        q.version.all = true;
    }
    let doomed: Vec<(String, String)> = select(
        store.objects(&root.name, &coll.id).unwrap_or(&[]),
        &q,
        Some(object_id),
    )
    .iter()
    .map(|o| (o.id.clone(), o.version.clone()))
    .collect();
    if doomed.is_empty() {
        return error(404, "Not found", "no such object");
    }
    match store.delete_objects(&root.name, &coll.id, &doomed) {
        Some(_) => TaxiiResponse {
            status: 200,
            headers: vec![("Content-Type".to_owned(), TAXII_MEDIA_TYPE.to_owned())],
            body: Vec::new(),
        },
        None => not_allowed("GET, HEAD", "this collection does not delete"),
    }
}

fn post_objects(
    cfg: &TaxiiConfig,
    wcfg: &TaxiiWriteConfig,
    store: &mut dyn TaxiiWriteStore,
    access: &Access<'_>,
    principal: &TaxiiPrincipal,
    req: &TaxiiHttpRequest<'_>,
    now: Timestamp,
) -> TaxiiResponse {
    let segs: Vec<&str> = req
        .path
        .strip_prefix('/')
        .and_then(|p| p.strip_suffix('/'))
        .map(|p| p.split('/').collect())
        .unwrap_or_default();
    let (root, coll) = match segs.as_slice() {
        [root, "collections", id, "objects"] => {
            let Some(r) = cfg.api_roots.iter().find(|r| r.name == *root) else {
                return error(404, "Not found", "unknown API root");
            };
            let Some(c) = Uuid::parse_str(id)
                .ok()
                .and_then(|u| r.collections.iter().find(|c| c.id == u))
            else {
                return error(404, "Not found", "unknown collection");
            };
            (r, c)
        }
        _ => {
            let mut r = error(
                405,
                "Method not allowed",
                "POST only to a collection's objects/",
            );
            r.headers.push(("Allow".to_owned(), "GET, HEAD".to_owned()));
            return r;
        }
    };
    if !access(&root.name, coll).1 {
        return error(403, "Forbidden", "collection is not writable");
    }
    if !content_type_ok(req.content_type) {
        return error(
            415,
            "Unsupported media type",
            "use Content-Type: application/taxii+json;version=2.1",
        );
    }
    if u64::try_from(req.body.len()).unwrap_or(u64::MAX) > cfg.max_content_length {
        return error(413, "Request too large", "body exceeds max_content_length");
    }
    let doc: Value = match serde_json::from_slice(req.body) {
        Ok(v) => v,
        Err(_) => return error(400, "Bad request", "body is not JSON"),
    };
    let Some(objects) = doc.get("objects").and_then(Value::as_array) else {
        return error(400, "Bad request", "body is not an envelope with objects");
    };
    if objects.len() > wcfg.max_objects_per_request {
        return error(413, "Request too large", "too many objects in one request");
    }
    let total = objects.len();
    let mut details: Vec<Option<(String, String, String)>> = Vec::with_capacity(total);
    let mut valid = Vec::new();
    for o in objects.iter().cloned() {
        match validate_object(o, now, wcfg) {
            Ok(so) => {
                details.push(None);
                valid.push(so);
            }
            Err(f) => details.push(Some(f)),
        }
    }
    let ids: Vec<(String, String)> = valid
        .iter()
        .map(|o| {
            (
                cut(&o.id, 300),
                if o.version.is_empty() {
                    now.to_rfc3339()
                } else {
                    cut(&o.version, 64)
                },
            )
        })
        .collect();
    let results = store.add_objects(&root.name, &coll.id, valid, wcfg.max_objects_per_collection);
    let mut successes = Vec::new();
    let mut failures = Vec::new();
    let mut success_count = 0u64;
    let mut failure_count = 0u64;
    let keep = wcfg.max_status_details;
    for f in details.iter().flatten() {
        failure_count = failure_count.saturating_add(1);
        if failures.len() < keep {
            failures.push(StatusDetail {
                id: f.0.clone(),
                version: f.1.clone(),
                message: Some(f.2.clone()),
            });
        }
    }
    for (k, (id, version)) in ids.into_iter().enumerate() {
        match results.get(k) {
            Some(Ok(_)) => {
                success_count = success_count.saturating_add(1);
                if successes.len() < keep {
                    successes.push(StatusDetail {
                        id,
                        version,
                        message: None,
                    });
                }
            }
            Some(Err(e)) => {
                failure_count = failure_count.saturating_add(1);
                if failures.len() < keep {
                    failures.push(StatusDetail {
                        id,
                        version,
                        message: Some(cut(e, 200)),
                    });
                }
            }
            None => {
                failure_count = failure_count.saturating_add(1);
                if failures.len() < keep {
                    failures.push(StatusDetail {
                        id,
                        version,
                        message: Some("not stored".to_owned()),
                    });
                }
            }
        }
    }
    let seq = store.next_sequence();
    let body_digest = hex::encode(Sha256::digest(req.body));
    let status_id = Uuid::new_v5(
        &TAXII_STATUS_NAMESPACE,
        format!(
            "{}|{}|{}|{}|{}|{body_digest}",
            root.name,
            coll.id,
            principal.name,
            now.unix_millis(),
            seq
        )
        .as_bytes(),
    );
    let status = TaxiiStatus {
        id: status_id,
        owner: principal.name.clone(),
        collection: coll.id,
        request_timestamp: now,
        total_count: u64::try_from(total).unwrap_or(u64::MAX),
        success_count,
        failure_count,
        successes,
        failures,
    };
    let body = status.to_json();
    store.put_status(&root.name, status, wcfg.max_statuses);
    respond(202, TAXII_MEDIA_TYPE, &body)
}
