//! Personas and profile releases delivered by the control plane.
//!
//! The control plane publishes a signed node catalogue beside the desired state
//! ([`rsh_core::fleet::catalogue`]). It names, by content hash, what the decoys refer to. The
//! node fetches what its own decoys refer to, checks it and keeps it under
//! `node.state_dir/delivery`. The rules are in `rsh-core`'s README ("Node catalogue"):
//!
//! * the catalogue's signature is checked under the pinned desired-state keys before it is
//!   read; an older generation is refused;
//! * an object is used only when its size and SHA-256 are those named; a release is checked
//!   as a whole (manifest, signature under `catalog.bundle_keys`, every file, the node's own
//!   policy) before anything is written;
//! * files are stored by hash, readable by the node only, written to a temporary file and
//!   renamed: no path comes from a document;
//! * anything refused or missing changes nothing: the last verified version is kept, across
//!   restarts too. A node that never had one does not fall back to a local file;
//! * a version refused for what it is (signature, format, the node's own policy and limits)
//!   is not fetched again until the catalogue names another, or the node restarts.
//!
//! A persona holds honey passwords. Nothing of a document goes into an error or a log line
//! here: failures are closed codes.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::ProfileRef;
use rsh_core::digest::{Sha256Digest, is_sha256_hex};
use rsh_core::fleet::Decoy;
use rsh_core::fleet::catalogue::{
    CatalogueError, CatalogueItemKind, ContentFailure, ContentProblem,
    DEFAULT_MAX_CATALOGUE_PAYLOAD, MAX_REPORT_ENTRIES, NodeCatalogue, NodeReport, ObjectRef,
    PersonaEntry, ReleaseEntry, WorldEntry, world_of,
};
use rsh_core::fleet::signing::{SignedDocument, TrustedKeys};
use rsh_core::ids::PersonaId;
use rsh_core::persona::Persona;
use rsh_profile::spec::ManifestSpec;
use rsh_profile::{Bundle, SignatureStatus};
use rsh_world::{FrozenWorld, World};

use super::{Catalog, LoadedPersona};
use crate::config::{DeliveryConfig, DesiredStateConfig};
use crate::desired::{Audience, HttpsSource};
use crate::error::FarmError;

/// Most stored catalogues read at start.
const MAX_STORED_CATALOGUES: usize = 64;
/// Longest wait, in one synchronisation, for the control plane's rate limit.
const MAX_BUSY_WAIT: Duration = Duration::from_secs(60);
/// A report that did not change is sent again after this long.
const REPORT_EVERY: Duration = Duration::from_secs(600);

/// Why a request to the control plane failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// No answer, or an answer that says nothing about the request.
    #[error("the control plane could not be reached: {0}")]
    Unreachable(String),
    /// The control plane does not hold it.
    #[error("the control plane does not hold it")]
    Missing,
    /// The answer is over the size bound.
    #[error("the answer is larger than the limit")]
    TooLarge,
    /// The node's token was refused.
    #[error("the control plane refused this node")]
    Refused,
    /// The node asked too often.
    #[error("too many requests; retry after {0:?}")]
    Busy(Duration),
}

/// Where the node catalogue and its content come from.
pub trait CatalogueSource: Send + Sync + 'static {
    /// Where, for logs.
    fn describe(&self) -> String;
    /// The signed catalogue document (at most `max` bytes), or `None` when the control plane
    /// has published none.
    fn catalogue(&self, max: u64) -> BoxFuture<'_, Result<Option<Vec<u8>>, FetchError>>;
    /// The object of SHA-256 `sha256`, at most `max` bytes. The caller verifies it.
    fn object(&self, sha256: Sha256Digest, max: u64) -> BoxFuture<'_, Result<Vec<u8>, FetchError>>;
    /// Sends the node's report.
    fn report<'a>(&'a self, report: &'a NodeReport) -> BoxFuture<'a, Result<(), FetchError>>;
}

/// The control plane over HTTPS: the routes beside `desired_state.url`, with its CA, node
/// token and timeout.
#[derive(Clone, Debug)]
pub struct HttpsCatalogueSource {
    https: HttpsSource,
    base: String,
}

/// The directory of an `https` URL, without query and fragment.
fn beside(url: &str) -> Option<String> {
    let url = url.split(['?', '#']).next().unwrap_or(url);
    let rest = url.strip_prefix("https://")?;
    let base = rest.rsplit_once('/').map_or(rest, |(base, _)| base);
    Some(format!("https://{base}"))
}

impl HttpsCatalogueSource {
    /// A source for the control plane of `cfg`.
    pub fn new(cfg: &DesiredStateConfig) -> Result<Self, FarmError> {
        let https = HttpsSource::new(cfg)?;
        let base = beside(https.url())
            .ok_or_else(|| FarmError::Config("desired_state.url is not an https URL".into()))?;
        Ok(Self { https, base })
    }

    /// A `POST` of `body` when there is one, else a `GET`, of `path` beside the desired state.
    async fn ask(
        &self,
        path: &str,
        headers: &[(&str, String)],
        body: Option<Vec<u8>>,
        max: u64,
    ) -> Result<Vec<u8>, FetchError> {
        let url = format!("{}/{path}", self.base);
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        let answer = self
            .https
            .send(&url, headers, body, max)
            .await
            .map_err(|e| match e {
                FarmError::NodeToken(_) => FetchError::Refused,
                other => FetchError::Unreachable(other.to_string()),
            })?;
        match answer.status.as_u16() {
            200..=299 => answer.body.ok_or(FetchError::TooLarge),
            401 | 403 => Err(FetchError::Refused),
            404 => Err(FetchError::Missing),
            429 => Err(FetchError::Busy(Duration::from_secs(
                answer.retry_after.unwrap_or(1),
            ))),
            status => Err(FetchError::Unreachable(format!("HTTP {status}"))),
        }
    }
}

impl CatalogueSource for HttpsCatalogueSource {
    fn describe(&self) -> String {
        format!("control plane {}", self.base)
    }

    fn catalogue(&self, max: u64) -> BoxFuture<'_, Result<Option<Vec<u8>>, FetchError>> {
        Box::pin(async move {
            match self.ask("catalogue", &[], None, max).await {
                Ok(bytes) => Ok(Some(bytes)),
                Err(FetchError::Missing) => Ok(None),
                Err(e) => Err(e),
            }
        })
    }

    fn object(&self, sha256: Sha256Digest, max: u64) -> BoxFuture<'_, Result<Vec<u8>, FetchError>> {
        Box::pin(async move {
            let path = format!("objects/{}", sha256.to_hex());
            self.ask(&path, &[], None, max).await
        })
    }

    fn report<'a>(&'a self, report: &'a NodeReport) -> BoxFuture<'a, Result<(), FetchError>> {
        Box::pin(async move {
            let body = serde_json::to_vec(report)
                .map_err(|e| FetchError::Unreachable(format!("report: {e}")))?;
            let headers = [("content-type", "application/json".to_owned())];
            self.ask("report", &headers, Some(body), 64 * 1024)
                .await
                .map(drop)
        })
    }
}

/// Where delivered content is written. [`DiskStorage`] in production.
pub trait Storage: Send + Sync + 'static {
    /// Writes `bytes` to `path` so that a reader finds what was there before or all of the new
    /// content, readable by the owner only.
    fn write(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()>;
}

/// The node's disk: a temporary file beside the target, synced, then renamed.
#[derive(Clone, Copy, Debug, Default)]
pub struct DiskStorage;

impl Storage for DiskStorage {
    fn write(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        let dir = path.parent().unwrap_or(Path::new("."));
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir)?;
        let tmp = path.with_extension("tmp");
        // Left by a write that did not finish.
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let written = options.open(&tmp).and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        });
        if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
            // A full disk must not keep the partial file.
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std::fs::File::open(dir)?.sync_all()
    }
}

/// What the decoys of this node refer to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    /// Personas.
    pub personas: BTreeSet<PersonaId>,
    /// Profile releases.
    pub releases: BTreeSet<ProfileRef>,
}

impl Wanted {
    /// What `decoys` refer to.
    pub fn of<'a>(decoys: impl IntoIterator<Item = &'a Decoy>) -> Self {
        let mut wanted = Self::default();
        for decoy in decoys {
            wanted.personas.insert(decoy.persona);
            wanted
                .releases
                .extend(decoy.profiles.iter().map(|b| b.profile.clone()));
        }
        wanted
    }
}

/// The delivered content, as the catalogue reads it: each name the newest accepted node
/// catalogue lists, with the version held or why there is none. A name it does not list is
/// read from the node's own files.
#[derive(Debug, Default)]
pub struct Delivered {
    personas: BTreeMap<PersonaId, Result<LoadedPersona, ContentFailure>>,
    releases: BTreeMap<ProfileRef, Result<Arc<Bundle>, ContentFailure>>,
    worlds: BTreeMap<String, LoadedWorld>,
}

/// A delivered world, checked against the hash the catalogue names.
#[derive(Clone, Debug)]
struct LoadedWorld {
    world: Arc<World>,
    sha256: Sha256Digest,
}

impl Delivered {
    /// The generated world `id`, when delivered and held.
    pub fn world(&self, id: &str) -> Option<Arc<World>> {
        self.worlds.get(id).map(|w| w.world.clone())
    }

    /// The SHA-256 of world `id`, when delivered and held.
    pub(crate) fn world_digest(&self, id: &str) -> Option<Sha256Digest> {
        self.worlds.get(id).map(|w| w.sha256)
    }

    /// The persona `id`, when the control plane delivers it.
    pub fn persona(&self, id: PersonaId) -> Option<&Result<LoadedPersona, ContentFailure>> {
        self.personas.get(&id)
    }

    /// The release `profile`, when the control plane delivers it.
    pub fn release(&self, profile: &ProfileRef) -> Option<&Result<Arc<Bundle>, ContentFailure>> {
        self.releases.get(profile)
    }

    /// Whether both views give a build the same content.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        fn persona(r: &Result<LoadedPersona, ContentFailure>) -> Result<&str, ContentFailure> {
            r.as_ref().map(|p| p.digest.as_str()).map_err(|c| *c)
        }
        fn release(
            r: &Result<Arc<Bundle>, ContentFailure>,
        ) -> Result<(&str, &SignatureStatus), ContentFailure> {
            r.as_ref()
                .map(|b| (b.digest(), b.signature()))
                .map_err(|c| *c)
        }
        self.personas.len() == other.personas.len()
            && self.releases.len() == other.releases.len()
            && self
                .worlds
                .iter()
                .map(|(k, w)| (k, w.sha256))
                .eq(other.worlds.iter().map(|(k, w)| (k, w.sha256)))
            && self
                .personas
                .iter()
                .all(|(k, v)| other.personas.get(k).map(persona) == Some(persona(v)))
            && self
                .releases
                .iter()
                .all(|(k, v)| other.releases.get(k).map(release) == Some(release(v)))
    }
}

/// A version the node holds.
struct Kept<E, V> {
    entry: E,
    value: V,
    /// Generation of the newest stored catalogue known to name it.
    from: u64,
}

struct Release {
    bundle: Arc<Bundle>,
    /// Every object it is made of.
    objects: Vec<Sha256Digest>,
}

/// Why a version was not taken.
#[derive(Clone, Copy, Debug)]
struct Refusal {
    code: ContentFailure,
    /// Decided on the whole content by the node's own checks, which the same entry would
    /// meet again. Not what the control plane or the disk may get right next time.
    lasting: bool,
}

impl Refusal {
    fn lasting(code: ContentFailure) -> Self {
        Self {
            code,
            lasting: true,
        }
    }
}

impl From<ContentFailure> for Refusal {
    fn from(code: ContentFailure) -> Self {
        Self {
            code,
            lasting: false,
        }
    }
}

/// The versions refused for good, by name: the entry that was, and why.
type Refused<K, E> = BTreeMap<K, (E, ContentFailure)>;

/// The failure of `entry`, when this very entry was refused for good.
fn refused_before<K: Ord, E: PartialEq>(
    refused: &Refused<K, E>,
    name: &K,
    entry: &E,
) -> Option<ContentFailure> {
    refused
        .get(name)
        .and_then(|(known, code)| (known == entry).then_some(*code))
}

fn remember<K: Ord, E: Clone>(refused: &mut Refused<K, E>, name: K, entry: &E, why: Refusal) {
    if why.lasting {
        refused.insert(name, (entry.clone(), why.code));
    } else {
        refused.remove(&name);
    }
}

#[derive(Default)]
struct Held {
    accepted: Option<NodeCatalogue>,
    personas: BTreeMap<PersonaId, Kept<PersonaEntry, LoadedPersona>>,
    releases: BTreeMap<ProfileRef, Kept<ReleaseEntry, Release>>,
    worlds: BTreeMap<String, Kept<WorldEntry, Arc<World>>>,
    persona_failures: BTreeMap<PersonaId, ContentFailure>,
    release_failures: BTreeMap<ProfileRef, ContentFailure>,
    world_failures: BTreeMap<String, ContentFailure>,
    catalogue_failure: Option<ContentFailure>,
    refused_personas: Refused<PersonaId, PersonaEntry>,
    refused_releases: Refused<ProfileRef, ReleaseEntry>,
    refused_worlds: Refused<String, WorldEntry>,
    /// Releases the control plane stopped answering for: their objects, so that what is
    /// stored of them stays for the next round.
    unfinished: BTreeMap<ProfileRef, Vec<Sha256Digest>>,
}

/// One synchronisation (or the reading of the store at start).
#[derive(Default)]
struct Session {
    /// The control plane is not asked: only what is stored is used.
    offline: bool,
    waited: Duration,
    /// Bytes in the object store, once counted.
    stored: Option<u64>,
}

/// Fetches, checks and keeps what the node catalogue names.
pub struct Delivery {
    source: Arc<dyn CatalogueSource>,
    catalog: Arc<Catalog>,
    keys: TrustedKeys,
    dir: PathBuf,
    storage: Arc<dyn Storage>,
    limits: DeliveryConfig,
    read_only: bool,
    /// The node the catalogue must be for, once [`Delivery::for_node`] named it.
    audience: Option<Audience>,
    held: tokio::sync::Mutex<Held>,
    reporter: Arc<Reporter>,
}

/// Sends the node's reports: those that changed, and now and then one that did not.
pub struct Reporter {
    source: Arc<dyn CatalogueSource>,
    env: Arc<dyn Env>,
    sent: Mutex<Option<(NodeReport, Duration)>>,
}

impl std::fmt::Debug for Reporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reporter")
            .field("source", &self.source.describe())
            .finish_non_exhaustive()
    }
}

impl Reporter {
    /// A reporter to `source`.
    pub fn new(source: Arc<dyn CatalogueSource>, env: Arc<dyn Env>) -> Self {
        Self {
            source,
            env,
            sent: Mutex::new(None),
        }
    }

    /// Sends `report` when it differs from the last one sent, or that one is old.
    pub async fn send(&self, report: NodeReport) {
        let now = self.env.monotonic();
        let due =
            self.sent.lock().as_ref().is_none_or(|(last, at)| {
                *last != report || now.saturating_sub(*at) >= REPORT_EVERY
            });
        if !due {
            return;
        }
        match self.source.report(&report).await {
            Ok(()) => *self.sent.lock() = Some((report, now)),
            Err(e) => tracing::debug!(error = %e, "node report not sent"),
        }
    }
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("source", &self.source.describe())
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// What the node's report says of the delivery.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeliveryStatus {
    /// Generation of the node catalogue in force.
    pub generation: Option<u64>,
    /// What could not be taken.
    pub problems: Vec<ContentProblem>,
}

fn failure_of(e: &FetchError) -> ContentFailure {
    match e {
        FetchError::Missing => ContentFailure::Missing,
        FetchError::TooLarge => ContentFailure::TooLarge,
        FetchError::Unreachable(_) | FetchError::Refused | FetchError::Busy(_) => {
            ContentFailure::Unreachable
        }
    }
}

/// A delivered persona: the JSON of [`Persona`].
fn parse_persona(id: PersonaId, bytes: &[u8]) -> Result<LoadedPersona, ContentFailure> {
    let persona: Persona = serde_json::from_slice(bytes).map_err(|_| ContentFailure::Invalid)?;
    if !persona.validate().is_empty() || persona.id.is_some_and(|other| other != id) {
        return Err(ContentFailure::Invalid);
    }
    Ok(LoadedPersona {
        persona: Arc::new(persona),
        digest: Sha256Digest::of(bytes).to_hex(),
    })
}

/// Whether `name` is a file this module writes.
fn ours(name: &str) -> bool {
    name.ends_with(".tmp")
        || is_sha256_hex(name)
        || name
            .strip_suffix(".json")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Removes the files of `dir` this module wrote and `keep` does not name.
fn remove_others(dir: &Path, keep: impl Fn(&str) -> bool) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if ours(name)
            && !keep(name)
            && let Err(e) = std::fs::remove_file(entry.path())
        {
            tracing::debug!(error = %e, "old delivered file not removed");
        }
    }
}

impl Delivery {
    /// A delivery from `source` into `state_dir/delivery`, for `catalog`. `keys` are the
    /// pinned desired-state keys, which sign the node catalogue too.
    pub fn new(
        source: Arc<dyn CatalogueSource>,
        catalog: Arc<Catalog>,
        keys: TrustedKeys,
        state_dir: &Path,
        env: Arc<dyn Env>,
    ) -> Self {
        let limits = catalog.config().delivery;
        let reporter = Arc::new(Reporter::new(source.clone(), env.clone()));
        Self {
            source,
            catalog,
            keys,
            dir: state_dir.join("delivery"),
            storage: Arc::new(DiskStorage),
            limits,
            read_only: false,
            audience: None,
            held: tokio::sync::Mutex::new(Held::default()),
            reporter,
        }
    }

    /// Takes only catalogues for farm node `node`, as [`crate::desired`] does of desired
    /// states. What a stored catalogue names counts as already seen.
    #[must_use]
    pub fn for_node(mut self, node: &str) -> Self {
        self.audience = Some(Audience::new(node));
        // Verifying a stored catalogue records that it named this node.
        let _ = self.stored_catalogues();
        self
    }

    /// Writes through `storage` instead of the disk.
    #[must_use]
    pub fn with_storage(mut self, storage: Arc<dyn Storage>) -> Self {
        self.storage = storage;
        self
    }

    /// Fetches and verifies, but writes and removes nothing (`--check`).
    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    fn catalogue_path(&self, generation: u64) -> PathBuf {
        self.dir
            .join("catalogues")
            .join(format!("{generation}.json"))
    }

    fn object_path(&self, sha256: Sha256Digest) -> PathBuf {
        self.dir.join("objects").join(sha256.to_hex())
    }

    /// The stored object `r`, when it is there and whole.
    fn stored(&self, r: ObjectRef) -> Option<Vec<u8>> {
        let path = self.object_path(r.sha256);
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if !meta.is_file() || meta.len() != r.size {
            return None;
        }
        let bytes = std::fs::read(&path).ok()?;
        r.matches(&bytes).then_some(bytes)
    }

    fn store_size(&self) -> u64 {
        let Ok(entries) = std::fs::read_dir(self.dir.join("objects")) else {
            return 0;
        };
        entries
            .flatten()
            .filter_map(|e| e.metadata().ok())
            .fold(0u64, |total, m| total.saturating_add(m.len()))
    }

    /// Stores verified `objects`, within `max_store_bytes`.
    fn keep(&self, objects: &[(ObjectRef, &[u8])]) -> Result<(), ContentFailure> {
        if self.read_only {
            return Ok(());
        }
        let missing: Vec<&(ObjectRef, &[u8])> = objects
            .iter()
            .filter(|(r, _)| self.stored(*r).is_none())
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let total = missing
            .iter()
            .fold(self.store_size(), |t, (r, _)| t.saturating_add(r.size));
        if total > self.limits.max_store_bytes {
            tracing::warn!(
                limit = self.limits.max_store_bytes,
                "delivered content would not fit in catalog.delivery.max_store_bytes"
            );
            return Err(ContentFailure::Storage);
        }
        for (r, bytes) in missing {
            self.storage
                .write(&self.object_path(r.sha256), bytes)
                .map_err(|e| {
                    tracing::warn!(error = %e.kind(), "delivered content could not be stored");
                    ContentFailure::Storage
                })?;
        }
        Ok(())
    }

    /// The object `r`: the stored one, else fetched and checked.
    async fn object(&self, session: &mut Session, r: ObjectRef) -> Result<Vec<u8>, ContentFailure> {
        self.object_within(session, r, self.limits.max_file_bytes)
            .await
    }

    async fn object_within(
        &self,
        session: &mut Session,
        r: ObjectRef,
        limit: u64,
    ) -> Result<Vec<u8>, ContentFailure> {
        if r.size > limit {
            return Err(ContentFailure::TooLarge);
        }
        if let Some(bytes) = self.stored(r) {
            return Ok(bytes);
        }
        loop {
            if session.offline {
                return Err(ContentFailure::Unreachable);
            }
            match self.source.object(r.sha256, r.size).await {
                Ok(bytes) if r.matches(&bytes) => return Ok(bytes),
                Ok(_) => return Err(ContentFailure::Mismatch),
                Err(FetchError::Busy(wait)) if session.waited < MAX_BUSY_WAIT => {
                    let wait = wait.clamp(Duration::from_millis(100), Duration::from_secs(5));
                    session.waited = session.waited.saturating_add(wait);
                    tokio::time::sleep(wait).await;
                }
                Err(e) => {
                    let failure = failure_of(&e);
                    // One timeout is enough: the rest of this round is not asked.
                    session.offline |= failure == ContentFailure::Unreachable;
                    return Err(failure);
                }
            }
        }
    }

    /// Whether `objects` not yet stored fit in the store beside what it holds.
    fn fits<'a>(
        &self,
        session: &mut Session,
        objects: impl Iterator<Item = &'a ObjectRef>,
    ) -> Result<(), ContentFailure> {
        if self.read_only {
            return Ok(());
        }
        let stored = *session.stored.get_or_insert_with(|| self.store_size());
        let total = objects
            .filter(|r| {
                std::fs::symlink_metadata(self.object_path(r.sha256))
                    .map_or(true, |m| m.len() != r.size)
            })
            .fold(stored, |t, r| t.saturating_add(r.size));
        if total > self.limits.max_store_bytes {
            tracing::warn!(
                limit = self.limits.max_store_bytes,
                "delivered content would not fit in catalog.delivery.max_store_bytes"
            );
            return Err(ContentFailure::Storage);
        }
        Ok(())
    }

    /// The object `r` of a release, stored as soon as its hash is checked: a release of more
    /// objects than one round can fetch is completed over several.
    async fn part(&self, session: &mut Session, r: ObjectRef) -> Result<Bytes, ContentFailure> {
        if r.size > self.limits.max_file_bytes {
            return Err(ContentFailure::TooLarge);
        }
        if let Some(bytes) = self.stored(r) {
            return Ok(bytes.into());
        }
        let bytes = self.object(session, r).await?;
        if !self.read_only {
            self.fits(session, std::iter::once(&r))?;
            self.storage
                .write(&self.object_path(r.sha256), &bytes)
                .map_err(|e| {
                    tracing::warn!(error = %e.kind(), "delivered content could not be stored");
                    ContentFailure::Storage
                })?;
            session.stored = session.stored.map(|t| t.saturating_add(r.size));
        }
        Ok(bytes.into())
    }

    async fn persona(
        &self,
        session: &mut Session,
        entry: &PersonaEntry,
    ) -> Result<LoadedPersona, Refusal> {
        let r = entry.object();
        let bytes = self.object(session, r).await?;
        let persona = parse_persona(entry.id, &bytes).map_err(Refusal::lasting)?;
        self.keep(&[(r, &bytes)])?;
        Ok(persona)
    }

    /// A delivered world: the canonical bytes of the frozen world the entry's hash names.
    async fn world(
        &self,
        session: &mut Session,
        entry: &WorldEntry,
    ) -> Result<Arc<World>, Refusal> {
        let r = entry.object();
        let bytes = self
            .object_within(session, r, self.limits.max_world_bytes)
            .await?;
        let frozen = FrozenWorld {
            hash: entry.sha256.to_hex(),
            canonical: bytes,
        };
        let id = entry.id.clone();
        let (frozen, world) = tokio::task::spawn_blocking(move || {
            let world = frozen.thaw().ok().filter(|w| w.meta.id == id);
            (frozen, world)
        })
        .await
        .map_err(|_| ContentFailure::Invalid)?;
        let world = world.ok_or(Refusal::lasting(ContentFailure::Invalid))?;
        self.keep(&[(r, &frozen.canonical)])?;
        Ok(Arc::new(world))
    }

    /// Takes the worlds that the held personas in `personas` take content from.
    async fn worlds(
        &self,
        held: &mut Held,
        session: &mut Session,
        catalogue: &NodeCatalogue,
        personas: &BTreeSet<PersonaId>,
    ) {
        let named: BTreeSet<String> = personas
            .iter()
            .filter_map(|id| held.personas.get(id))
            .flat_map(|kept| &kept.value.persona.content_roots)
            .filter_map(|root| world_of(&root.source))
            .map(str::to_owned)
            .collect();
        held.world_failures.retain(|id, _| named.contains(id));
        for entry in &catalogue.worlds {
            if !named.contains(&entry.id) {
                continue;
            }
            if let Some(kept) = held.worlds.get_mut(&entry.id)
                && kept.entry == *entry
            {
                kept.from = catalogue.generation;
                held.world_failures.remove(&entry.id);
                continue;
            }
            if let Some(code) = refused_before(&held.refused_worlds, &entry.id, entry) {
                held.world_failures.insert(entry.id.clone(), code);
                continue;
            }
            match self.world(session, entry).await {
                Ok(value) => {
                    held.refused_worlds.remove(&entry.id);
                    held.world_failures.remove(&entry.id);
                    let kept = Kept {
                        entry: entry.clone(),
                        value,
                        from: catalogue.generation,
                    };
                    held.worlds.insert(entry.id.clone(), kept);
                }
                Err(why) => {
                    tracing::warn!(world = %entry.id, code = %why.code, "delivered world not taken");
                    held.world_failures.insert(entry.id.clone(), why.code);
                    remember(&mut held.refused_worlds, entry.id.clone(), entry, why);
                }
            }
        }
        held.worlds
            .retain(|id, _| named.contains(id) && catalogue.worlds.iter().any(|w| &w.id == id));
    }

    /// The files a manifest lists, within the limits. Their paths are only names inside the
    /// bundle: nothing is written under them.
    fn listed(
        &self,
        manifest: &[u8],
        signature: usize,
    ) -> Result<Vec<(String, ObjectRef)>, ContentFailure> {
        let spec: ManifestSpec =
            serde_yaml_ng::from_slice(manifest).map_err(|_| ContentFailure::Invalid)?;
        if spec.files.len() > self.limits.max_files {
            return Err(ContentFailure::TooLarge);
        }
        let mut total = u64::try_from(manifest.len().saturating_add(signature)).unwrap_or(u64::MAX);
        let mut seen = BTreeSet::new();
        let mut files = Vec::with_capacity(spec.files.len());
        for file in spec.files {
            if file.path == "manifest.yaml"
                || file.path == "signature.yaml"
                || !seen.insert(file.path.clone())
            {
                return Err(ContentFailure::Invalid);
            }
            let sha256 = Sha256Digest::parse(&file.sha256).map_err(|_| ContentFailure::Invalid)?;
            total = total.saturating_add(file.size);
            if file.size > self.limits.max_file_bytes || total > self.limits.max_release_bytes {
                return Err(ContentFailure::TooLarge);
            }
            files.push((
                file.path,
                ObjectRef {
                    sha256,
                    size: file.size,
                },
            ));
        }
        Ok(files)
    }

    /// The release of `entry`. `parts` receives the objects it is made of, once they are
    /// known.
    async fn release(
        &self,
        session: &mut Session,
        entry: &ReleaseEntry,
        parts: &mut Vec<Sha256Digest>,
    ) -> Result<Release, Refusal> {
        let manifest = self.part(session, entry.manifest).await?;
        parts.push(entry.manifest.sha256);
        let signature = match entry.signature {
            Some(r) => {
                parts.push(r.sha256);
                Some(self.part(session, r).await?)
            }
            None => None,
        };
        let listed = self
            .listed(&manifest, signature.as_ref().map_or(0, Bytes::len))
            .map_err(Refusal::lasting)?;
        parts.extend(listed.iter().map(|(_, r)| r.sha256));
        // Refused before anything more is fetched when it could not be kept whole.
        self.fits(session, listed.iter().map(|(_, r)| r))?;
        let mut files = BTreeMap::new();
        for (path, r) in listed {
            files.insert(path, self.part(session, r).await?);
        }
        files.insert("manifest.yaml".to_owned(), manifest);
        if let Some(bytes) = signature {
            files.insert("signature.yaml".to_owned(), bytes);
        }
        let catalog = self.catalog.clone();
        let profile = entry.profile.clone();
        let bundle = tokio::task::spawn_blocking(move || catalog.delivered_bundle(&profile, files))
            .await
            .map_err(|_| ContentFailure::Invalid)?
            .map_err(Refusal::lasting)?;
        Ok(Release {
            bundle,
            objects: parts.clone(),
        })
    }

    fn verify(&self, bytes: &[u8]) -> Result<NodeCatalogue, ContentFailure> {
        let doc: SignedDocument =
            serde_json::from_slice(bytes).map_err(|_| ContentFailure::Invalid)?;
        let catalogue = NodeCatalogue::verify(&doc, &self.keys, DEFAULT_MAX_CATALOGUE_PAYLOAD)
            .map_err(|e| {
                tracing::error!(error = %e, "node catalogue refused");
                match e {
                    CatalogueError::Signing(_) => ContentFailure::BadSignature,
                    CatalogueError::Invalid(_) => ContentFailure::Invalid,
                }
            })?;
        if let Some(audience) = &self.audience
            && let Err((_, why)) = audience.admit(catalogue.audience.as_deref())
        {
            tracing::error!(error = %why, "node catalogue refused");
            return Err(ContentFailure::Invalid);
        }
        Ok(catalogue)
    }

    /// Takes a fetched catalogue document into force, when it verifies, is not older and can
    /// be stored.
    fn accept(&self, held: &mut Held, bytes: &[u8]) -> Result<(), ContentFailure> {
        let catalogue = self.verify(bytes)?;
        if let Some(current) = &held.accepted {
            if catalogue.generation < current.generation {
                tracing::error!(
                    generation = catalogue.generation,
                    accepted = current.generation,
                    "older node catalogue refused"
                );
                return Err(ContentFailure::Outdated);
            }
            if catalogue.generation == current.generation {
                return Ok(());
            }
        }
        if !self.read_only {
            self.storage
                .write(&self.catalogue_path(catalogue.generation), bytes)
                .map_err(|e| {
                    tracing::warn!(error = %e.kind(), "the node catalogue could not be stored");
                    ContentFailure::Storage
                })?;
        }
        held.accepted = Some(catalogue);
        Ok(())
    }

    fn stored_catalogues(&self) -> Vec<NodeCatalogue> {
        let dir = self.dir.join("catalogues");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut generations: Vec<u64> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.strip_suffix(".json")?.parse().ok())
            .collect();
        generations.sort_unstable_by(|a, b| b.cmp(a));
        generations.truncate(MAX_STORED_CATALOGUES);
        let max =
            u64::try_from(DEFAULT_MAX_CATALOGUE_PAYLOAD.saturating_mul(2)).unwrap_or(u64::MAX);
        generations
            .into_iter()
            .filter_map(|generation| {
                let path = self.catalogue_path(generation);
                if std::fs::metadata(&path).ok()?.len() > max {
                    return None;
                }
                let catalogue = self.verify(&std::fs::read(&path).ok()?).ok()?;
                (catalogue.generation == generation).then_some(catalogue)
            })
            .collect()
    }

    /// Takes up what an earlier run stored, without asking the control plane. Each version is
    /// verified again.
    pub async fn load_stored(&self) {
        let catalogues = self.stored_catalogues();
        let Some(newest) = catalogues.first().cloned() else {
            return;
        };
        let mut held = self.held.lock().await;
        let mut session = Session {
            offline: true,
            ..Session::default()
        };
        for wanted in &newest.personas {
            for catalogue in &catalogues {
                let Some(entry) = catalogue.persona(wanted.id) else {
                    continue;
                };
                if let Ok(value) = self.persona(&mut session, entry).await {
                    let kept = Kept {
                        entry: entry.clone(),
                        value,
                        from: catalogue.generation,
                    };
                    held.personas.insert(wanted.id, kept);
                    break;
                }
            }
        }
        for wanted in &newest.releases {
            for catalogue in &catalogues {
                let Some(entry) = catalogue.release(&wanted.profile) else {
                    continue;
                };
                if let Ok(value) = self.release(&mut session, entry, &mut Vec::new()).await {
                    let kept = Kept {
                        entry: entry.clone(),
                        value,
                        from: catalogue.generation,
                    };
                    held.releases.insert(wanted.profile.clone(), kept);
                    break;
                }
            }
        }
        let personas: BTreeSet<PersonaId> = held.personas.keys().copied().collect();
        for catalogue in &catalogues {
            self.worlds(&mut held, &mut session, catalogue, &personas)
                .await;
            // An older catalogue only fills what the newer ones could not give.
            if held.world_failures.is_empty() {
                break;
            }
        }
        held.accepted = Some(newest);
        self.install(&held);
    }

    async fn refresh(&self, held: &mut Held, session: &mut Session) {
        let max =
            u64::try_from(DEFAULT_MAX_CATALOGUE_PAYLOAD.saturating_mul(2)).unwrap_or(u64::MAX);
        held.catalogue_failure = match self.source.catalogue(max).await {
            Ok(None) => None,
            Ok(Some(bytes)) => self.accept(held, &bytes).err(),
            Err(e) => {
                tracing::warn!(error = %e, "node catalogue not fetched; keeping the last one");
                session.offline = true;
                Some(failure_of(&e))
            }
        };
    }

    /// Fetches the node catalogue and what `wanted` needs of it. Returns whether what the
    /// catalogue serves changed: decoys are then to be reconciled again.
    pub async fn sync(&self, wanted: &Wanted) -> bool {
        let mut held = self.held.lock().await;
        let mut session = Session::default();
        self.refresh(&mut held, &mut session).await;
        if let Some(catalogue) = held.accepted.clone() {
            let generation = catalogue.generation;
            for entry in &catalogue.personas {
                if !wanted.personas.contains(&entry.id) {
                    continue;
                }
                if let Some(kept) = held.personas.get_mut(&entry.id)
                    && kept.entry == *entry
                {
                    kept.from = generation;
                    held.persona_failures.remove(&entry.id);
                    continue;
                }
                if let Some(code) = refused_before(&held.refused_personas, &entry.id, entry) {
                    held.persona_failures.insert(entry.id, code);
                    continue;
                }
                match self.persona(&mut session, entry).await {
                    Ok(value) => {
                        held.refused_personas.remove(&entry.id);
                        held.persona_failures.remove(&entry.id);
                        let kept = Kept {
                            entry: entry.clone(),
                            value,
                            from: generation,
                        };
                        held.personas.insert(entry.id, kept);
                    }
                    Err(why) => {
                        tracing::warn!(persona = %entry.id, code = %why.code, "delivered persona not taken");
                        held.persona_failures.insert(entry.id, why.code);
                        remember(&mut held.refused_personas, entry.id, entry, why);
                    }
                }
            }
            for entry in &catalogue.releases {
                if !wanted.releases.contains(&entry.profile) {
                    continue;
                }
                if let Some(kept) = held.releases.get_mut(&entry.profile)
                    && kept.entry == *entry
                {
                    kept.from = generation;
                    held.release_failures.remove(&entry.profile);
                    continue;
                }
                if let Some(code) = refused_before(&held.refused_releases, &entry.profile, entry) {
                    held.release_failures.insert(entry.profile.clone(), code);
                    continue;
                }
                let mut parts = Vec::new();
                let taken = self.release(&mut session, entry, &mut parts).await;
                // Kept only while the control plane is the reason it is not complete.
                if matches!(
                    taken,
                    Err(Refusal {
                        code: ContentFailure::Unreachable | ContentFailure::Missing,
                        ..
                    })
                ) {
                    held.unfinished.insert(entry.profile.clone(), parts);
                } else {
                    held.unfinished.remove(&entry.profile);
                }
                match taken {
                    Ok(value) => {
                        held.refused_releases.remove(&entry.profile);
                        held.release_failures.remove(&entry.profile);
                        let kept = Kept {
                            entry: entry.clone(),
                            value,
                            from: generation,
                        };
                        held.releases.insert(entry.profile.clone(), kept);
                    }
                    Err(why) => {
                        tracing::warn!(release = %entry.profile, code = %why.code, "delivered release not taken");
                        held.release_failures
                            .insert(entry.profile.clone(), why.code);
                        remember(
                            &mut held.refused_releases,
                            entry.profile.clone(),
                            entry,
                            why,
                        );
                    }
                }
            }
            self.worlds(&mut held, &mut session, &catalogue, &wanted.personas)
                .await;
            // What the catalogue no longer names is the node's own files' business again.
            held.personas
                .retain(|id, _| catalogue.persona(*id).is_some());
            held.releases
                .retain(|profile, _| catalogue.release(profile).is_some());
            held.persona_failures
                .retain(|id, _| wanted.personas.contains(id) && catalogue.persona(*id).is_some());
            held.release_failures.retain(|profile, _| {
                wanted.releases.contains(profile) && catalogue.release(profile).is_some()
            });
            held.unfinished.retain(|profile, _| {
                wanted.releases.contains(profile) && catalogue.release(profile).is_some()
            });
            held.refused_personas
                .retain(|id, _| catalogue.persona(*id).is_some());
            held.refused_releases
                .retain(|profile, _| catalogue.release(profile).is_some());
            held.refused_worlds
                .retain(|id, _| catalogue.worlds.iter().any(|w| &w.id == id));
            self.prune(&held);
        }
        self.install(&held)
    }

    /// Removes stored catalogues and objects that nothing held needs.
    fn prune(&self, held: &Held) {
        let Some(accepted) = held.accepted.as_ref().filter(|_| !self.read_only) else {
            return;
        };
        let mut catalogues = BTreeSet::from([accepted.generation]);
        let mut objects = BTreeSet::new();
        for kept in held.personas.values() {
            catalogues.insert(kept.from);
            objects.insert(kept.entry.sha256.to_hex());
        }
        for kept in held.releases.values() {
            catalogues.insert(kept.from);
            objects.extend(kept.value.objects.iter().map(Sha256Digest::to_hex));
        }
        objects.extend(held.unfinished.values().flatten().map(Sha256Digest::to_hex));
        for kept in held.worlds.values() {
            catalogues.insert(kept.from);
            objects.insert(kept.entry.sha256.to_hex());
        }
        remove_others(&self.dir.join("catalogues"), |name| {
            name.strip_suffix(".json")
                .and_then(|n| n.parse::<u64>().ok())
                .is_some_and(|g| catalogues.contains(&g))
        });
        remove_others(&self.dir.join("objects"), |name| objects.contains(name));
    }

    /// Makes the held versions the ones the catalogue reads; whether that changed anything.
    fn install(&self, held: &Held) -> bool {
        let mut view = Delivered::default();
        if let Some(catalogue) = &held.accepted {
            for entry in &catalogue.personas {
                let found = match held.personas.get(&entry.id) {
                    Some(kept) => Ok(kept.value.clone()),
                    None => Err(held
                        .persona_failures
                        .get(&entry.id)
                        .copied()
                        .unwrap_or(ContentFailure::Missing)),
                };
                view.personas.insert(entry.id, found);
            }
            for entry in &catalogue.releases {
                let found = match held.releases.get(&entry.profile) {
                    Some(kept) => Ok(kept.value.bundle.clone()),
                    None => Err(held
                        .release_failures
                        .get(&entry.profile)
                        .copied()
                        .unwrap_or(ContentFailure::Missing)),
                };
                view.releases.insert(entry.profile.clone(), found);
            }
            for (id, kept) in &held.worlds {
                let loaded = LoadedWorld {
                    world: kept.value.clone(),
                    sha256: kept.entry.sha256,
                };
                view.worlds.insert(id.clone(), loaded);
            }
        }
        self.catalog.install(Arc::new(view))
    }

    /// The catalogue in force and what could not be taken.
    pub async fn status(&self) -> DeliveryStatus {
        let held = self.held.lock().await;
        let catalogue = held.catalogue_failure.map(|code| ContentProblem {
            kind: CatalogueItemKind::Catalogue,
            name: "catalogue".into(),
            code,
        });
        let personas = held
            .persona_failures
            .iter()
            .map(|(id, code)| ContentProblem {
                kind: CatalogueItemKind::Persona,
                name: id.to_string(),
                code: *code,
            });
        let releases = held
            .release_failures
            .iter()
            .map(|(profile, code)| ContentProblem {
                kind: CatalogueItemKind::Release,
                name: profile.to_string(),
                code: *code,
            });
        let worlds = held.world_failures.iter().map(|(id, code)| ContentProblem {
            kind: CatalogueItemKind::World,
            name: id.clone(),
            code: *code,
        });
        DeliveryStatus {
            generation: held.accepted.as_ref().map(|c| c.generation),
            problems: catalogue
                .into_iter()
                .chain(personas)
                .chain(releases)
                .chain(worlds)
                .take(MAX_REPORT_ENTRIES)
                .collect(),
        }
    }

    /// Sends `report` when it differs from the last one sent, or that one is old.
    pub async fn report(&self, report: NodeReport) {
        self.reporter.send(report).await;
    }

    /// What sends the reports.
    pub(crate) fn reporter(&self) -> Arc<Reporter> {
        self.reporter.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_delivery_routes_sit_beside_the_desired_state() {
        assert_eq!(
            beside("https://cp.example.test/api/v1/nodes/desired-state?x=1").as_deref(),
            Some("https://cp.example.test/api/v1/nodes")
        );
        assert_eq!(beside("http://cp.example.test/x"), None);
    }

    #[test]
    fn only_the_module_s_own_files_are_removed() {
        assert!(ours("12.json"));
        assert!(ours("12.tmp"));
        assert!(ours(&"a".repeat(64)));
        assert!(!ours("notes.txt"));
        assert!(!ours(".json"));
        assert!(!ours("key.json"));
    }
}
