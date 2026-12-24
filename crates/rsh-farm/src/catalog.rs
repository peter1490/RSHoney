//! The node's local catalogue: documents the desired state refers to by name.
//!
//! * personas (`prs_…` → persona YAML), whose fact tree feeds the profile runtime;
//! * profile bundles (`name@version` → directory), verified by manifest hash, optional digest
//!   pin, and signature against pinned keys;
//! * TLS personas, certificate templates or PEM chains, HTTP/2 personas and NTLM personas.
//!
//! Nothing here is fetched from a location the attacker can influence: every path comes from
//! the node configuration, every name from the signed desired state.
//!
//! Personas and profile releases that the control plane delivers ([`delivery`]) come before
//! the local files.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use rsh_base::Env;
use rsh_core::ProfileRef;
use rsh_core::digest::Sha256Digest;
use rsh_core::fleet::catalogue::{ContentFailure, ContentSource};
use rsh_core::ids::{DecoyId, PersonaId};
use rsh_core::persona::{CertificateSpec, Persona, PersonaError};
use rsh_http2::H2Persona;
use rsh_profile::{Bundle, GateStatus, LoadOptions, SignatureStatus, SignatureVerifier};
use rsh_proto_ntlm::NtlmPersona;
use rsh_tls::cert::{
    CertExtension, ChainTemplate, GeneralName, NameAttr, RdnSpec, TimeSpec, generate,
};
use rsh_tls::{CertifiedKey, IdentityEntry, PrivateKey, ServerIdentity, TlsPersona};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::{BundleLocation, CatalogConfig};
use crate::error::FarmError;

pub mod delivery;
pub mod world;

use delivery::Delivered;

/// Largest descriptor (persona, TLS persona, template…) read.
pub const MAX_DESCRIPTOR_BYTES: u64 = 4 * 1024 * 1024;

/// A catalogue document a decoy build read through the catalogue (service descriptors such as
/// engine personas, dialects and manifests; TLS, HTTP/2 and NTLM personas; certificates).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DocRef {
    /// [`Catalog::descriptor`] `kind`/`name`.
    Descriptor {
        /// Descriptor kind.
        kind: String,
        /// Descriptor name.
        name: String,
    },
    /// [`Catalog::tls_persona`].
    TlsPersona(String),
    /// [`Catalog::h2_persona`].
    H2Persona(String),
    /// [`Catalog::ntlm_persona`].
    NtlmPersona(String),
    /// The catalogue certificate (template or PEM) [`Catalog::identity`] read.
    Certificate(String),
}

impl std::fmt::Display for DocRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Descriptor { kind, name } => write!(f, "descriptor:{kind}/{name}"),
            Self::TlsPersona(n) => write!(f, "tls-persona:{n}"),
            Self::H2Persona(n) => write!(f, "h2-persona:{n}"),
            Self::NtlmPersona(n) => write!(f, "ntlm-persona:{n}"),
            Self::Certificate(n) => write!(f, "certificate:{n}"),
        }
    }
}

thread_local! {
    static READS: RefCell<Option<BTreeMap<DocRef, String>>> = const { RefCell::new(None) };
}

fn note(doc: DocRef, digest: String) {
    READS.with(|r| {
        if let Some(m) = r.borrow_mut().as_mut() {
            m.insert(doc, digest);
        }
    });
}

/// Reads document `doc` at `path`. A failed read is recorded too, as
/// [`Catalog::document_digest`] would see it, so that the file turning up is a change.
fn read_doc(path: &Path, doc: DocRef) -> Result<Vec<u8>, FarmError> {
    let read = read_limited(path);
    note(
        doc,
        read.as_ref()
            .map_or_else(|_| "unreadable".to_owned(), |b| sha256_hex(b)),
    );
    read
}

/// Records that document `doc` was looked for and is not in the catalogue.
fn note_missing(doc: DocRef) {
    note(doc, "missing".to_owned());
}

/// Records the catalogue documents read on this thread (with the SHA-256 of the bytes read)
/// from [`ReadScope::begin`] to [`ReadScope::finish`]. Decoy builds are synchronous, so a
/// build's reads are exactly those of its scope; scopes nest.
#[derive(Debug)]
pub struct ReadScope {
    prev: Option<Option<BTreeMap<DocRef, String>>>,
}

impl ReadScope {
    /// Starts recording.
    pub fn begin() -> Self {
        let prev = READS.with(|r| r.replace(Some(BTreeMap::new())));
        Self { prev: Some(prev) }
    }

    /// Stops recording; the documents read and their digests.
    pub fn finish(mut self) -> BTreeMap<DocRef, String> {
        self.close()
    }

    /// Restores the enclosing scope, which sees the reads too: also when a build fails.
    fn close(&mut self) -> BTreeMap<DocRef, String> {
        let Some(prev) = self.prev.take() else {
            return BTreeMap::new();
        };
        let reads = READS.with(|r| r.replace(prev)).unwrap_or_default();
        READS.with(|r| {
            if let Some(m) = r.borrow_mut().as_mut() {
                m.extend(reads.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
        });
        reads
    }
}

impl Drop for ReadScope {
    fn drop(&mut self) {
        self.close();
    }
}

/// The releases a build took: digest of the manifest and where it came from.
pub(crate) type ReleasesRead = BTreeMap<ProfileRef, (Sha256Digest, ContentSource)>;

thread_local! {
    static RELEASES: RefCell<Option<ReleasesRead>> = const { RefCell::new(None) };
}

fn note_release(profile: &ProfileRef, bundle: &Bundle, source: ContentSource) {
    RELEASES.with(|r| {
        if let Some(m) = r.borrow_mut().as_mut()
            && let Ok(digest) = Sha256Digest::parse(bundle.digest())
        {
            m.insert(profile.clone(), (digest, source));
        }
    });
}

/// The releases [`Catalog::bundle`] gave on this thread while `build` ran (a decoy build is
/// synchronous).
pub(crate) fn releases_read<T>(build: impl FnOnce() -> T) -> (T, ReleasesRead) {
    let previous = RELEASES.with(|r| r.replace(Some(ReleasesRead::new())));
    let built = build();
    let read = RELEASES.with(|r| r.replace(previous)).unwrap_or_default();
    (built, read)
}

/// Ed25519 verification of bundle signatures against pinned keys.
#[derive(Debug, Default)]
pub struct BundleVerifier {
    keys: BTreeMap<String, ed25519_dalek::VerifyingKey>,
}

impl BundleVerifier {
    /// Builds the verifier from `key id → hex public key`.
    pub fn from_hex(keys: &BTreeMap<String, String>) -> Result<Self, FarmError> {
        let mut out = BTreeMap::new();
        for (id, h) in keys {
            let mut b = [0u8; 32];
            hex::decode_to_slice(h.trim(), &mut b).map_err(|_| {
                FarmError::Config(format!("catalog.bundle_keys.{id}: not 32 hex bytes"))
            })?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&b)
                .map_err(|e| FarmError::Config(format!("catalog.bundle_keys.{id}: {e}")))?;
            out.insert(id.clone(), vk);
        }
        Ok(Self { keys: out })
    }

    /// Whether any key is configured.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl SignatureVerifier for BundleVerifier {
    fn verify(
        &self,
        algorithm: &str,
        key_id: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), String> {
        if !algorithm.eq_ignore_ascii_case("ed25519") {
            return Err(format!("unsupported algorithm {}", truncate(algorithm, 32)));
        }
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| format!("key {} is not trusted", truncate(key_id, 64)))?;
        let sig: [u8; 64] = signature
            .try_into()
            .map_err(|_| "signature is not 64 bytes".to_owned())?;
        key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&sig))
            .map_err(|_| "signature does not verify".to_owned())
    }
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// A persona parse error without the parser's words when they are about an account: they
/// quote the value, which can be a password.
fn without_secrets(e: &PersonaError) -> String {
    match e {
        PersonaError::Parse {
            path, line, column, ..
        } if path.contains("account") || path.contains("password") => format!(
            "at `{path}` (line {}, column {}): not a valid account",
            line.unwrap_or(0),
            column.unwrap_or(0)
        ),
        other => other.to_string(),
    }
}

/// A loaded persona and the digest of its document.
#[derive(Debug, Clone)]
pub struct LoadedPersona {
    /// The persona.
    pub persona: Arc<Persona>,
    /// SHA-256 of the document (changes trigger a decoy reload).
    pub digest: String,
}

/// Personas with their world's accounts kept, at most.
const MAX_WORLD_PERSONAS: usize = 256;

/// Personas merged with their world's accounts, by the digests of both.
type WorldPersonas = BTreeMap<(String, String), Arc<Persona>>;

/// The catalogue.
pub struct Catalog {
    cfg: CatalogConfig,
    state_dir: Option<PathBuf>,
    env: Arc<dyn Env>,
    verifier: Arc<BundleVerifier>,
    bundles: Mutex<BTreeMap<(PathBuf, String), Arc<Bundle>>>,
    kept: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    delivered: RwLock<Arc<Delivered>>,
    world_personas: Mutex<WorldPersonas>,
}

impl std::fmt::Debug for Catalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Catalog")
            .field("bundles_cached", &self.bundles.lock().len())
            .finish_non_exhaustive()
    }
}

fn read_limited(path: &Path) -> Result<Vec<u8>, FarmError> {
    let meta = std::fs::metadata(path).map_err(|e| FarmError::io(path, e))?;
    if meta.len() > MAX_DESCRIPTOR_BYTES {
        return Err(FarmError::Config(format!(
            "{} is larger than {MAX_DESCRIPTOR_BYTES} bytes",
            path.display()
        )));
    }
    std::fs::read(path).map_err(|e| FarmError::io(path, e))
}

/// Writes `bytes` to a new file readable by its owner only.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// Names from the desired state become file names: only `[A-Za-z0-9._@-]`, no `..`.
fn safe_name(name: &str) -> Option<&str> {
    let ok = !name.is_empty()
        && name.len() <= 200
        && !name.contains("..")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'));
    ok.then_some(name)
}

fn locate(
    map: &BTreeMap<String, PathBuf>,
    dir: Option<&PathBuf>,
    name: &str,
    exts: &[&str],
) -> Option<PathBuf> {
    if let Some(p) = map.get(name) {
        return Some(p.clone());
    }
    let dir = dir?;
    let name = safe_name(name)?;
    exts.iter()
        .map(|e| dir.join(format!("{name}.{e}")))
        .find(|p| p.is_file())
}

impl Catalog {
    /// A catalogue over `cfg`. Generated certificates are kept under `state_dir/certs`.
    pub fn new(
        cfg: CatalogConfig,
        state_dir: Option<PathBuf>,
        env: Arc<dyn Env>,
    ) -> Result<Self, FarmError> {
        let verifier = Arc::new(BundleVerifier::from_hex(&cfg.bundle_keys)?);
        Ok(Self {
            cfg,
            state_dir,
            env,
            verifier,
            bundles: Mutex::new(BTreeMap::new()),
            kept: Mutex::new(BTreeMap::new()),
            delivered: RwLock::default(),
            world_personas: Mutex::new(BTreeMap::new()),
        })
    }

    /// Puts what the control plane delivers in front of the local files; whether that changed
    /// what a build would take.
    pub(crate) fn install(&self, delivered: Arc<Delivered>) -> bool {
        let mut current = self.delivered.write();
        let changed = !current.same_as(&delivered);
        *current = delivered;
        changed
    }

    /// The text of service descriptor `name` of `kind`.
    ///
    /// A descriptor is a document a service parses itself: an engine persona, a directory,
    /// a mailbox seed, a MIB tree. It is looked up in `catalog.descriptors[kind][name]`, then
    /// as `<descriptors_dir>/<kind>/<name>.<ext>` with `ext` one of `yaml`, `yml`, `json`,
    /// `toml`, `ldif`, `txt`. `kind` and `name` must be plain names; nothing is read outside
    /// the configured locations, and at most [`MAX_DESCRIPTOR_BYTES`] are read.
    pub fn descriptor(&self, kind: &str, name: &str) -> Result<String, FarmError> {
        let doc = DocRef::Descriptor {
            kind: kind.to_owned(),
            name: name.to_owned(),
        };
        let path = self
            .descriptor_path(kind, name)
            .inspect_err(|_| note_missing(doc.clone()))?;
        let bytes = read_doc(&path, doc)?;
        String::from_utf8(bytes)
            .map_err(|_| FarmError::Config(format!("{} is not UTF-8", path.display())))
    }

    fn descriptor_path(&self, kind: &str, name: &str) -> Result<PathBuf, FarmError> {
        let missing =
            || FarmError::Config(format!("descriptor {kind}/{name} is not in the catalogue"));
        match self.cfg.descriptors.get(kind).and_then(|m| m.get(name)) {
            Some(p) => Ok(p.clone()),
            None => {
                let dir = self.cfg.descriptors_dir.as_ref().ok_or_else(missing)?;
                let kind_dir = dir.join(safe_name(kind).ok_or_else(missing)?);
                let name = safe_name(name).ok_or_else(missing)?;
                ["yaml", "yml", "json", "toml", "ldif", "txt"]
                    .iter()
                    .map(|e| kind_dir.join(format!("{name}.{e}")))
                    .find(|p| p.is_file())
                    .ok_or_else(missing)
            }
        }
    }

    fn doc_path(&self, doc: &DocRef) -> Result<PathBuf, FarmError> {
        let missing = || FarmError::Config(format!("{doc} is not in the catalogue"));
        match doc {
            DocRef::Descriptor { kind, name } => self.descriptor_path(kind, name),
            DocRef::TlsPersona(n) => locate(
                &self.cfg.tls_personas,
                self.cfg.tls_personas_dir.as_ref(),
                n,
                &["yaml", "yml"],
            )
            .ok_or_else(missing),
            DocRef::H2Persona(n) => locate(
                &self.cfg.h2_personas,
                self.cfg.h2_personas_dir.as_ref(),
                n,
                &["yaml", "yml"],
            )
            .ok_or_else(missing),
            DocRef::NtlmPersona(n) => self.cfg.ntlm_personas.get(n).cloned().ok_or_else(missing),
            DocRef::Certificate(n) => locate(
                &self.cfg.certificates,
                self.cfg.certificates_dir.as_ref(),
                n,
                &["pem", "yaml", "yml"],
            )
            .ok_or_else(missing),
        }
    }

    /// The SHA-256 of document `doc` as it is now (`missing` or `unreadable` when it cannot be
    /// read: a digest no document has, so a decoy that read it is rebuilt).
    pub fn document_digest(&self, doc: &DocRef) -> String {
        match self.doc_path(doc) {
            Ok(p) => read_limited(&p).map_or_else(|_| "unreadable".to_owned(), |b| sha256_hex(&b)),
            Err(_) => "missing".to_owned(),
        }
    }

    /// Bytes generated once and kept: `generate` runs the first time `kind`/`name` is asked
    /// for, and the same bytes are returned from then on, across restarts when the node has a
    /// state directory (`state_dir/kept/<kind>/<name>`, readable by the owner only).
    ///
    /// For secrets a decoy must keep stable, such as SSH host keys or per-decoy service keys.
    /// Without a state directory the bytes live for the life of the process.
    pub fn persistent(
        &self,
        kind: &str,
        name: &str,
        generate: &mut dyn FnMut() -> Vec<u8>,
    ) -> Result<Vec<u8>, FarmError> {
        let bad = || FarmError::Config(format!("kept item {kind}/{name}: not a plain name"));
        let kind = safe_name(kind).ok_or_else(bad)?;
        let name = safe_name(name).ok_or_else(bad)?;
        let key = (kind.to_owned(), name.to_owned());
        let mut kept = self.kept.lock();
        if let Some(b) = kept.get(&key) {
            return Ok(b.clone());
        }
        let path = self
            .state_dir
            .as_ref()
            .map(|d| d.join("kept").join(kind).join(name));
        if let Some(path) = path.as_ref().filter(|p| p.is_file()) {
            let bytes = read_limited(path)?;
            kept.insert(key, bytes.clone());
            return Ok(bytes);
        }
        let bytes = generate();
        if let Some(path) = &path
            && let Err(e) = write_private(path, &bytes)
        {
            tracing::warn!(error = %e, path = %path.display(), "could not store a kept item");
        }
        kept.insert(key, bytes.clone());
        Ok(bytes)
    }

    /// The configuration.
    pub fn config(&self) -> &CatalogConfig {
        &self.cfg
    }

    /// Loads persona `id`: the delivered one when the control plane delivers it, else the
    /// local file. A persona of a world the node holds also has the world's accounts of its
    /// host (its own win), and a digest that changes with the world, so that a changed world
    /// rebuilds the decoys that live in it.
    pub fn persona(&self, id: &PersonaId) -> Result<LoadedPersona, FarmError> {
        self.own_persona(id).map(|p| self.in_world(p))
    }

    /// The persona as its document says, with the world's accounts when it names a world
    /// the node holds.
    fn in_world(&self, loaded: LoadedPersona) -> LoadedPersona {
        let Some(name) = world::world_id(&loaded.persona) else {
            return loaded;
        };
        let (held, digest) = {
            let delivered = self.delivered.read();
            match (delivered.world(&name), delivered.world_digest(&name)) {
                (Some(w), Some(d)) => (w, d.to_string()),
                _ => return loaded,
            }
        };
        let combined = sha256_hex(format!("{}+{digest}", loaded.digest).as_bytes());
        let key = (loaded.digest.clone(), digest);
        if let Some(persona) = self.world_personas.lock().get(&key) {
            return LoadedPersona {
                persona: persona.clone(),
                digest: combined,
            };
        }
        let persona = Arc::new(with_world_accounts(&loaded.persona, &held));
        let mut kept = self.world_personas.lock();
        if kept.len() >= MAX_WORLD_PERSONAS {
            kept.clear();
        }
        kept.insert(key, persona.clone());
        LoadedPersona {
            persona,
            digest: combined,
        }
    }

    fn own_persona(&self, id: &PersonaId) -> Result<LoadedPersona, FarmError> {
        if let Some(found) = self.delivered.read().persona(*id) {
            return found.clone().map_err(|code| {
                FarmError::Config(format!(
                    "persona {id} is delivered by the control plane and not held ({code})"
                ))
            });
        }
        let key = id.to_string();
        let path = locate(
            &self.cfg.personas,
            self.cfg.personas_dir.as_ref(),
            &key,
            &["yaml", "yml"],
        )
        .ok_or_else(|| FarmError::Config(format!("persona {key} is not in the catalogue")))?;
        let bytes = read_limited(&path)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| FarmError::Config(format!("{}: not UTF-8", path.display())))?;
        let persona = Persona::from_yaml_str(&text).map_err(|e| {
            FarmError::Config(format!("{}: {}", path.display(), without_secrets(&e)))
        })?;
        if let Some(pid) = &persona.id
            && pid != id
        {
            return Err(FarmError::Config(format!(
                "{} declares persona id {pid}, the desired state asks for {id}",
                path.display()
            )));
        }
        Ok(LoadedPersona {
            persona: Arc::new(persona),
            digest: sha256_hex(text.as_bytes()),
        })
    }

    fn bundle_path(&self, r: &ProfileRef) -> Option<(PathBuf, Option<String>)> {
        let key = r.to_string();
        if let Some(loc) = self.cfg.bundles.get(&key) {
            return Some((loc.path().to_path_buf(), loc.pin().map(str::to_owned)));
        }
        let dir = self.cfg.bundles_dir.as_ref()?;
        let name = safe_name(&key)?;
        let p = dir.join(name);
        p.is_dir().then_some((p, None))
    }

    /// The release `r`, verified per the catalogue policy: the delivered one when the control
    /// plane delivers it, else the local bundle.
    pub fn bundle(&self, r: &ProfileRef) -> Result<Arc<Bundle>, FarmError> {
        let delivered = self.delivered.read().release(r).cloned();
        let (bundle, source) = match delivered {
            Some(found) => {
                let bundle = found.map_err(|code| {
                    FarmError::Config(format!(
                        "bundle {r} is delivered by the control plane and not held ({code})"
                    ))
                })?;
                (bundle, ContentSource::Delivered)
            }
            None => (self.local_bundle(r)?, ContentSource::Local),
        };
        note_release(r, &bundle, source);
        Ok(bundle)
    }

    /// The generated world `id` as the control plane delivers it (a `world:<id>/…` content
    /// root of a delivered persona), for the service engines to take content from.
    pub fn world(&self, id: &str) -> Option<Arc<rsh_world::World>> {
        self.delivered.read().world(id)
    }

    fn load_options(&self) -> LoadOptions {
        LoadOptions {
            require_manifest: true,
            require_signature: self.cfg.require_bundle_signature,
            verifier: if self.verifier.is_empty() {
                None
            } else {
                Some(self.verifier.clone() as Arc<dyn SignatureVerifier>)
            },
            require_gate_pass: self.cfg.require_gate_pass,
            ..LoadOptions::default()
        }
    }

    /// Whether a loaded bundle is the release `r` and meets the node's policy.
    fn check_bundle(&self, r: &ProfileRef, bundle: &Bundle) -> Result<(), String> {
        if bundle.id() != r.name() {
            return Err(format!(
                "it is `{}`, the desired state asks for `{}`",
                bundle.id(),
                r.name()
            ));
        }
        let product = &bundle.spec().product;
        if product.version != r.version() && product.build != r.version() {
            return Err(format!(
                "product version {} (build {}) does not match",
                product.version, product.build
            ));
        }
        if self.cfg.require_bundle_signature
            && !matches!(bundle.signature(), SignatureStatus::Verified { .. })
        {
            return Err("signature not verified".into());
        }
        if self.cfg.require_gate_pass && bundle.gate_status() != GateStatus::Passed {
            return Err("fidelity gate not passed".into());
        }
        Ok(())
    }

    /// Whether this node serves only profiles whose fidelity gate passed.
    pub fn requires_gate(&self) -> bool {
        self.cfg.require_gate_pass
    }

    /// The release `r` from delivered `files`, under the node's own policy: the pinned digest
    /// of `catalog.bundles`, the signature under `catalog.bundle_keys`, the gate.
    pub(crate) fn delivered_bundle(
        &self,
        r: &ProfileRef,
        files: BTreeMap<String, Bytes>,
    ) -> Result<Arc<Bundle>, ContentFailure> {
        let manifest = files.get("manifest.yaml").ok_or(ContentFailure::Invalid)?;
        if let Some(pin) = self
            .cfg
            .bundles
            .get(&r.to_string())
            .and_then(BundleLocation::pin)
            && !pin.eq_ignore_ascii_case(&sha256_hex(manifest))
        {
            tracing::warn!(release = %r, "delivered release does not match the pinned digest");
            return Err(ContentFailure::Mismatch);
        }
        let unsigned = !files.contains_key("signature.yaml");
        if unsigned && self.cfg.require_bundle_signature {
            tracing::warn!(release = %r, "delivered release is not signed");
            return Err(ContentFailure::Unsigned);
        }
        let bundle = Bundle::from_files(files, &self.load_options()).map_err(|e| {
            tracing::warn!(release = %r, error = %e, "delivered release refused");
            if e.diagnostics
                .iter()
                .any(|d| d.location.file == "signature.yaml")
            {
                ContentFailure::BadSignature
            } else {
                ContentFailure::Invalid
            }
        })?;
        self.check_bundle(r, &bundle).map_err(|why| {
            tracing::warn!(release = %r, %why, "delivered release refused");
            ContentFailure::Invalid
        })?;
        Ok(Arc::new(bundle))
    }

    /// Loads (or returns the cached) local bundle for `r`.
    fn local_bundle(&self, r: &ProfileRef) -> Result<Arc<Bundle>, FarmError> {
        let (path, pin) = self
            .bundle_path(r)
            .ok_or_else(|| FarmError::Config(format!("bundle {r} is not in the catalogue")))?;
        let manifest = path.join("manifest.yaml");
        let manifest_bytes = read_limited(&manifest)?;
        let digest = sha256_hex(&manifest_bytes);
        if let Some(pin) = &pin
            && !pin.eq_ignore_ascii_case(&digest)
        {
            return Err(FarmError::Config(format!(
                "bundle {r}: manifest digest {digest} does not match the pinned {pin}"
            )));
        }
        if let Some(b) = self.bundles.lock().get(&(path.clone(), digest.clone())) {
            return Ok(b.clone());
        }
        let bundle = Bundle::load_dir(&path, &self.load_options())
            .map_err(|e| FarmError::Config(format!("bundle {r}: {e}")))?;
        if bundle.digest() != digest {
            return Err(FarmError::Config(format!(
                "bundle {r}: manifest changed while loading"
            )));
        }
        self.check_bundle(r, &bundle)
            .map_err(|why| FarmError::Config(format!("bundle {r} at {}: {why}", path.display())))?;
        let bundle = Arc::new(bundle);
        let mut cache = self.bundles.lock();
        if cache.len() > 256 {
            cache.clear();
        }
        cache.insert((path, digest), bundle.clone());
        Ok(bundle)
    }

    fn yaml<T: serde::de::DeserializeOwned>(path: &Path, doc: DocRef) -> Result<T, FarmError> {
        let bytes = read_doc(path, doc)?;
        serde_yaml_ng::from_slice(&bytes)
            .map_err(|e| FarmError::Config(format!("{}: {e}", path.display())))
    }

    /// Loads TLS persona `name` and validates it.
    pub fn tls_persona(&self, name: &str) -> Result<Arc<TlsPersona>, FarmError> {
        let path = locate(
            &self.cfg.tls_personas,
            self.cfg.tls_personas_dir.as_ref(),
            name,
            &["yaml", "yml"],
        )
        .ok_or_else(|| {
            note_missing(DocRef::TlsPersona(name.to_owned()));
            FarmError::Config(format!("TLS persona {name} is not in the catalogue"))
        })?;
        let p: TlsPersona = Self::yaml(&path, DocRef::TlsPersona(name.to_owned()))?;
        p.validate()
            .map_err(|e| FarmError::Config(format!("TLS persona {name}: {:?}", e.problems)))?;
        Ok(Arc::new(p))
    }

    /// Loads HTTP/2 persona `name` and validates it.
    pub fn h2_persona(&self, name: &str) -> Result<Arc<H2Persona>, FarmError> {
        let path = locate(
            &self.cfg.h2_personas,
            self.cfg.h2_personas_dir.as_ref(),
            name,
            &["yaml", "yml"],
        )
        .ok_or_else(|| {
            note_missing(DocRef::H2Persona(name.to_owned()));
            FarmError::Config(format!("HTTP/2 persona {name} is not in the catalogue"))
        })?;
        let p: H2Persona = Self::yaml(&path, DocRef::H2Persona(name.to_owned()))?;
        p.validate()
            .map_err(|e| FarmError::Config(format!("HTTP/2 persona {name}: {e}")))?;
        Ok(Arc::new(p))
    }

    /// Loads NTLM persona `name` and validates it.
    pub fn ntlm_persona(&self, name: &str) -> Result<Arc<NtlmPersona>, FarmError> {
        let path = self.cfg.ntlm_personas.get(name).cloned().ok_or_else(|| {
            FarmError::Config(format!("NTLM persona {name} is not in the catalogue"))
        })?;
        let p: NtlmPersona = Self::yaml(&path, DocRef::NtlmPersona(name.to_owned()))?;
        p.validate()
            .map_err(|e| FarmError::Config(format!("NTLM persona {name}: {e}")))?;
        Ok(Arc::new(p))
    }

    /// The server identity for surface certificate `name` of `decoy`.
    ///
    /// `name` is first looked up among the persona's certificates (by id); the entry's
    /// `template` (or `reference`) then names the catalogue certificate, and its subject,
    /// names and validity override the template's leaf. A PEM file (chain plus PKCS#8 key)
    /// is used as is. A generated identity is stored under `state_dir/certs` so that it stays
    /// the same across restarts.
    pub fn identity(
        &self,
        decoy: &DecoyId,
        persona: &Persona,
        name: &str,
    ) -> Result<Arc<ServerIdentity>, FarmError> {
        let spec = persona.certificates.iter().find(|c| c.id == name);
        let catalogue_name = spec
            .and_then(|c| c.template.clone().or_else(|| c.reference.clone()))
            .unwrap_or_else(|| name.to_owned());
        let path = locate(
            &self.cfg.certificates,
            self.cfg.certificates_dir.as_ref(),
            &catalogue_name,
            &["pem", "yaml", "yml"],
        )
        .ok_or_else(|| {
            note_missing(DocRef::Certificate(catalogue_name.clone()));
            FarmError::Config(format!(
                "certificate {catalogue_name} is not in the catalogue"
            ))
        })?;
        let bytes = read_doc(&path, DocRef::Certificate(catalogue_name.clone()))?;
        if path.extension().and_then(|e| e.to_str()) == Some("pem") {
            let (chain, key) = parse_pem_identity(&bytes)
                .map_err(|e| FarmError::Config(format!("{}: {e}", path.display())))?;
            return Ok(Arc::new(identity_for(chain, key, spec)));
        }
        let mut template: ChainTemplate = serde_yaml_ng::from_slice(&bytes)
            .map_err(|e| FarmError::Config(format!("{}: {e}", path.display())))?;
        if let Some(spec) = spec {
            apply_overrides(&mut template, spec);
        }
        let input = serde_json::to_vec(&template).unwrap_or_default();
        let input_digest = sha256_hex(&input);
        let cache = self.state_dir.as_ref().and_then(|d| {
            let file = safe_name(&format!("{decoy}.{name}"))?.to_owned();
            let dir = d.join("certs");
            Some((
                dir.join(format!("{file}.pem")),
                dir.join(format!("{file}.input")),
            ))
        });
        if let Some((pem_path, input_path)) = &cache
            && let Ok(stored) = std::fs::read(pem_path)
            && std::fs::read_to_string(input_path).ok().as_deref() == Some(input_digest.as_str())
            && let Ok((chain, key)) = parse_pem_identity(&stored)
        {
            return Ok(Arc::new(identity_for(chain, key, spec)));
        }
        let generated = generate(&template, self.env.as_ref())
            .map_err(|e| FarmError::Config(format!("certificate {catalogue_name}: {e}")))?;
        let ck = generated.certified_key().ok_or_else(|| {
            FarmError::Config(format!("certificate {catalogue_name}: empty chain"))
        })?;
        if let Some((pem_path, input_path)) = &cache {
            let mut pem = String::new();
            for der in &ck.chain {
                pem.push_str(&rsh_tls::cert::to_pem("CERTIFICATE", der));
            }
            if let Ok(k) = ck.key.to_pkcs8_der() {
                pem.push_str(&rsh_tls::cert::to_pem("PRIVATE KEY", &k));
            }
            let res = std::fs::create_dir_all(pem_path.parent().unwrap_or(Path::new(".")))
                .and_then(|()| std::fs::write(pem_path, pem))
                .and_then(|()| std::fs::write(input_path, &input_digest));
            if let Err(e) = res {
                tracing::warn!(error = %e, "could not store the generated certificate");
            }
        }
        Ok(Arc::new(identity_for(ck.chain, ck.key, spec)))
    }
}

/// `persona` with the accounts its world gives its host. An account the persona has keeps
/// its own values.
fn with_world_accounts(persona: &Persona, world: &rsh_world::World) -> Persona {
    let mut out = persona.clone();
    let Some(host) = world::host_of(world, persona).map(|h| h.id.clone()) else {
        return out;
    };
    let derived = match rsh_world::derive_persona(world, &host) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(persona = %persona.persona, error = %e, "no accounts from the world");
            return out;
        }
    };
    for account in derived.accounts {
        if !out
            .accounts
            .iter()
            .any(|a| a.username.eq_ignore_ascii_case(&account.username))
        {
            out.accounts.push(account);
        }
    }
    out
}

fn identity_for(
    chain: Vec<Vec<u8>>,
    key: PrivateKey,
    spec: Option<&CertificateSpec>,
) -> ServerIdentity {
    let mut names = Vec::new();
    if let Some(s) = spec {
        names.push(s.subject_cn.clone());
        names.extend(s.subject_alt_names.iter().cloned());
    }
    ServerIdentity {
        entries: vec![IdentityEntry {
            names,
            keys: vec![CertifiedKey::new(chain, key)],
        }],
        default_entry: 0,
    }
}

fn apply_overrides(t: &mut ChainTemplate, spec: &CertificateSpec) {
    let leaf = &mut t.leaf;
    let mut cn_set = false;
    for rdn in &mut leaf.subject {
        let attrs: Vec<&mut NameAttr> = match rdn {
            RdnSpec::Single(a) => vec![a],
            RdnSpec::Multi(v) => v.iter_mut().collect(),
        };
        for a in attrs {
            if a.attr.eq_ignore_ascii_case("CN") {
                a.value = spec.subject_cn.clone();
                cn_set = true;
            }
        }
    }
    if !cn_set {
        leaf.subject.push(RdnSpec::Single(NameAttr {
            attr: "CN".into(),
            value: spec.subject_cn.clone(),
            encoding: Default::default(),
        }));
    }
    if !spec.subject_alt_names.is_empty() {
        let names: Vec<GeneralName> = spec
            .subject_alt_names
            .iter()
            .map(|n| {
                if n.parse::<std::net::IpAddr>().is_ok() {
                    GeneralName::Ip(n.clone())
                } else {
                    GeneralName::Dns(n.clone())
                }
            })
            .collect();
        let mut replaced = false;
        for ext in &mut leaf.extensions {
            if let CertExtension::SubjectAltName { names: n, .. } = ext {
                *n = names.clone();
                replaced = true;
            }
        }
        if !replaced {
            leaf.extensions.push(CertExtension::SubjectAltName {
                critical: false,
                names,
            });
        }
    }
    leaf.validity.not_before = TimeSpec::Absolute {
        time: spec.not_before.to_string(),
    };
    leaf.validity.not_after = TimeSpec::Absolute {
        time: spec.not_after.to_string(),
    };
}

/// Parses a PEM file holding a certificate chain (leaf first) and a PKCS#8 private key.
pub fn parse_pem_identity(pem: &[u8]) -> Result<(Vec<Vec<u8>>, PrivateKey), String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    let chain: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(pem)
        .map(|c| c.map(|c| c.as_ref().to_vec()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    if chain.is_empty() {
        return Err("no certificate".into());
    }
    let key = PrivatePkcs8KeyDer::from_pem_slice(pem).map_err(|e| format!("private key: {e}"))?;
    let key = PrivateKey::from_pkcs8_der(key.secret_pkcs8_der()).map_err(|e| e.to_string())?;
    Ok((chain, key))
}

/// The runtime fact tree of a persona: its typed facts, with the free `facts` map merged at
/// the root (typed values win), so profile references like `host.name` resolve.
///
/// What the persona keeps secret never enters the tree: the accounts keep their names,
/// roles and services but lose their passwords ([`strip_kept_secrets`]). Every placeholder a
/// service or a profile renders reads this tree, so none can render a password; credentials
/// are checked through `HoneyAuth`, which holds the passwords itself.
pub fn runtime_facts(persona: &Persona) -> Value {
    let mut tree = persona.facts();
    let free = persona.facts.clone();
    if let Value::Object(root) = &mut tree {
        for (k, v) in free {
            match root.get_mut(&k) {
                Some(existing) => merge_missing(existing, v),
                None => {
                    root.insert(k, v);
                }
            }
        }
    }
    strip_kept_secrets(&mut tree);
    tree
}

/// Removes the persona's kept secrets from a fact tree: the `password` of every entry of
/// `accounts`, and the `reference` (object-store or vault location of the key) of every
/// entry of `certificates`.
pub fn strip_kept_secrets(tree: &mut Value) {
    for (list, field) in [("accounts", "password"), ("certificates", "reference")] {
        if let Some(Value::Array(items)) = tree.get_mut(list) {
            for item in items {
                if let Value::Object(fields) = item {
                    fields.remove(field);
                }
            }
        }
    }
}

fn merge_missing(dst: &mut Value, src: Value) {
    if let (Value::Object(d), Value::Object(s)) = (dst, src) {
        for (k, v) in s {
            match d.get_mut(&k) {
                Some(existing) => merge_missing(existing, v),
                None => {
                    d.insert(k, v);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    #[test]
    fn safe_names_refuse_traversal() {
        assert!(safe_name("../etc/passwd").is_none());
        assert!(safe_name(".hidden").is_none());
        assert!(safe_name("a/b").is_none());
        assert!(safe_name("illustrative-gateway@4.2.1").is_some());
    }

    #[test]
    fn descriptors_come_from_the_map_or_the_directory_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kind_dir = dir.path().join("ssh");
        std::fs::create_dir_all(&kind_dir).expect("mkdir");
        std::fs::write(kind_dir.join("edge.yaml"), "banner: x\n").expect("write");
        let mapped = dir.path().join("elsewhere.json");
        std::fs::write(&mapped, "{}").expect("write");
        let mut cfg = CatalogConfig {
            descriptors_dir: Some(dir.path().to_path_buf()),
            ..CatalogConfig::default()
        };
        cfg.descriptors
            .entry("snmp".to_owned())
            .or_default()
            .insert("tree".to_owned(), mapped);
        let env: Arc<dyn Env> = Arc::new(rsh_base::TestEnv::default());
        let cat = Catalog::new(cfg, None, env).expect("catalog");
        assert_eq!(cat.descriptor("ssh", "edge").expect("dir"), "banner: x\n");
        assert_eq!(cat.descriptor("snmp", "tree").expect("map"), "{}");
        assert!(cat.descriptor("ssh", "missing").is_err());
        assert!(cat.descriptor("ssh", "../ssh/edge").is_err());
        assert!(cat.descriptor("../ssh", "edge").is_err());
        assert!(cat.descriptor("ssh/..", "edge").is_err());
    }

    #[test]
    fn kept_items_are_generated_once_and_survive_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let open = || {
            let env: Arc<dyn Env> = Arc::new(rsh_base::TestEnv::default());
            Catalog::new(
                CatalogConfig::default(),
                Some(dir.path().to_path_buf()),
                env,
            )
            .expect("catalog")
        };
        let mut calls = 0u8;
        let cat = open();
        let mut make = || {
            calls += 1;
            vec![calls; 4]
        };
        let a = cat
            .persistent("ssh-hostkey", "dcy_1", &mut make)
            .expect("a");
        let b = cat
            .persistent("ssh-hostkey", "dcy_1", &mut make)
            .expect("b");
        let other = cat
            .persistent("ssh-hostkey", "dcy_2", &mut make)
            .expect("c");
        assert_eq!(a, b);
        assert_ne!(a, other);
        let again = open()
            .persistent("ssh-hostkey", "dcy_1", &mut make)
            .expect("restart");
        assert_eq!(a, again);
        assert!(cat.persistent("../x", "dcy_1", &mut make).is_err());
        assert!(cat.persistent("ssh-hostkey", "a/b", &mut make).is_err());
        assert_eq!(calls, 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.path().join("kept").join("ssh-hostkey").join("dcy_1");
            let mode = std::fs::metadata(p).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn bundle_verifier_checks_ed25519() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert("k1".to_owned(), hex::encode(key.verifying_key().to_bytes()));
        let v = BundleVerifier::from_hex(&keys).expect("keys");
        let sig = key.sign(b"manifest").to_bytes();
        assert!(v.verify("ed25519", "k1", b"manifest", &sig).is_ok());
        assert!(v.verify("ed25519", "k1", b"tampered", &sig).is_err());
        assert!(v.verify("ed25519", "k2", b"manifest", &sig).is_err());
        assert!(v.verify("rsa", "k1", b"manifest", &sig).is_err());
        assert!(v.verify("ed25519", "k1", b"manifest", &sig[..10]).is_err());
    }

    #[test]
    fn free_facts_merge_under_typed_ones() {
        let y = r#"
persona: gw-edge-01
host: { hostname: gw-edge-01, dns_domain: example.test }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-02-27T08:00:00Z
facts:
  host: { name: gw-edge-01, hostname: ignored }
  product: { version_label: "4.2.1 (build 1187)" }
"#;
        let p = Persona::from_yaml_str(y).expect("persona");
        let t = runtime_facts(&p);
        assert_eq!(t["host"]["name"], "gw-edge-01");
        assert_eq!(t["host"]["hostname"], "gw-edge-01");
        assert_eq!(t["product"]["version_label"], "4.2.1 (build 1187)");
    }

    #[test]
    fn the_fact_tree_holds_no_password() {
        let y = r#"
persona: gw-edge-01
host: { hostname: gw-edge-01 }
os: { family: other, name: Demo, version: "1" }
timezone: UTC
install_date: 2025-01-01T00:00:00Z
last_boot: 2026-02-27T08:00:00Z
accounts:
  - { username: admin, password: "Fact-Canary-77", role: administrator, honey: true, services: ["*"] }
  - { username: old, password: "Fact-Canary-88", role: user, services: [ssh], disabled: true }
"#;
        let p = Persona::from_yaml_str(y).expect("persona");
        let t = runtime_facts(&p);
        let text = t.to_string();
        assert!(!text.contains("Fact-Canary"), "{text}");
        assert!(!text.contains("\"password\""), "{text}");
        assert_eq!(t["accounts"][0]["username"], "admin");
        assert_eq!(rsh_core::persona::lookup(&t, "accounts.0.password"), None);
        assert_eq!(rsh_core::persona::lookup(&t, "accounts.1.password"), None);
    }
}
