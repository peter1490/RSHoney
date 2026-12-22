//! Obtaining and verifying the signed desired state.
//!
//! A document is accepted only when its signature verifies against a pinned key, it parses,
//! and its generation is not older than the one already applied (rollback protection). The
//! last verified document is kept under the state directory and used when the control plane
//! is unreachable at start.
//!
//! The node tells the control plane it applies a generation only once that document is on
//! disk: what it could not write is tried again at every poll, and reported until it is.
//! Without a state directory nothing is kept, and a restarted node serves nothing until it is
//! given a document again.
//!
//! The control plane names, inside what it signs, the farm node a document is for. A node
//! refuses a document that names another one. A document that names none is taken until the
//! node has verified one that names it, and refused from then on: an older control plane
//! still works, and its documents cannot be played back to a node that has moved on.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use rsh_base::{BoxFuture, Env};
use rsh_core::fleet::DesiredState;
use rsh_core::fleet::catalogue::DocumentFailure;
use rsh_core::fleet::signing::{SignedDocument, SigningError, TrustedKeys};
use rsh_core::timestamp::Timestamp;

use crate::catalog::delivery::{DiskStorage, Storage};
use crate::config::DesiredStateConfig;
use crate::error::FarmError;

/// Name of the last-good copy under the state directory.
pub const LAST_GOOD_FILE: &str = "desired-state.last-good.json";

/// A source of signed desired-state documents (bytes of a `SignedDocument` JSON).
pub trait StateSource: Send + Sync + 'static {
    /// Where the document comes from, for logs.
    fn describe(&self) -> String;
    /// Fetches the current document.
    fn fetch(&self) -> BoxFuture<'_, Result<Vec<u8>, FarmError>>;
}

/// Reads a local file.
#[derive(Debug, Clone)]
pub struct FileSource {
    path: PathBuf,
    max: u64,
}

impl FileSource {
    /// A source reading `path`, refusing documents over `max` bytes.
    pub fn new(path: impl Into<PathBuf>, max: u64) -> Self {
        Self {
            path: path.into(),
            max,
        }
    }
}

impl StateSource for FileSource {
    fn describe(&self) -> String {
        format!("file {}", self.path.display())
    }

    fn fetch(&self) -> BoxFuture<'_, Result<Vec<u8>, FarmError>> {
        Box::pin(async move {
            let meta = tokio::fs::metadata(&self.path)
                .await
                .map_err(|e| FarmError::io(&self.path, e))?;
            if meta.len() > self.max {
                return Err(FarmError::DesiredState(format!(
                    "{} is larger than {} bytes",
                    self.path.display(),
                    self.max
                )));
            }
            tokio::fs::read(&self.path)
                .await
                .map_err(|e| FarmError::io(&self.path, e))
        })
    }
}

/// Largest node token accepted.
pub const MAX_TOKEN_BYTES: u64 = 4096;

/// Reads the node token from `path`: at most [`MAX_TOKEN_BYTES`], trimmed, non-empty, visible
/// ASCII only (it goes into an HTTP header). Errors name the file, never its content.
pub fn read_node_token(path: &Path) -> Result<String, FarmError> {
    let bad = |why: &str| {
        FarmError::NodeToken(format!(
            "desired_state.token_file {}: {why}",
            path.display()
        ))
    };
    let meta = std::fs::metadata(path).map_err(|e| bad(&format!("not readable ({})", e.kind())))?;
    if meta.len() > MAX_TOKEN_BYTES {
        return Err(bad(&format!("larger than {MAX_TOKEN_BYTES} bytes")));
    }
    let bytes = std::fs::read(path).map_err(|e| bad(&format!("not readable ({})", e.kind())))?;
    let token = std::str::from_utf8(&bytes)
        .map_err(|_| bad("not text"))?
        .trim()
        .to_owned();
    if token.is_empty() {
        return Err(bad("empty"));
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(bad("holds characters a bearer token cannot hold"));
    }
    Ok(token)
}

/// Pulls from the control plane over HTTPS (rustls, no redirects, no proxies), presenting
/// the node token as `Authorization: Bearer`.
#[derive(Clone)]
pub struct HttpsSource {
    client: reqwest::Client,
    url: String,
    max: usize,
    token_file: PathBuf,
}

impl std::fmt::Debug for HttpsSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsSource")
            .field("url", &self.url)
            .field("token_file", &self.token_file)
            .finish_non_exhaustive()
    }
}

impl HttpsSource {
    /// Builds the client from the configuration.
    pub fn new(cfg: &DesiredStateConfig) -> Result<Self, FarmError> {
        let url = cfg
            .url
            .clone()
            .ok_or_else(|| FarmError::Config("desired_state.url is not set".into()))?;
        Self::to(cfg, url, Duration::from_millis(cfg.timeout_ms))
    }

    /// A client for `url` on the same control plane: the CA, token and size bound of `cfg`,
    /// each request bounded by `timeout`.
    pub(crate) fn to(
        cfg: &DesiredStateConfig,
        url: String,
        timeout: Duration,
    ) -> Result<Self, FarmError> {
        let token_file = cfg.token_file.clone().ok_or_else(|| {
            FarmError::Config("desired_state.url needs desired_state.token_file".into())
        })?;
        // Readable and well-formed now; re-read at each pull (rotation).
        read_node_token(&token_file)?;
        let mut roots = rustls::RootCertStore::empty();
        match &cfg.ca_file {
            Some(path) => {
                let pem = std::fs::read(path).map_err(|e| FarmError::io(path, e))?;
                use rustls::pki_types::pem::PemObject;
                let mut added = 0usize;
                for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
                    let cert = cert.map_err(|e| FarmError::Config(format!("ca_file: {e}")))?;
                    roots
                        .add(cert)
                        .map_err(|e| FarmError::Config(format!("ca_file: {e}")))?;
                    added += 1;
                }
                if added == 0 {
                    return Err(FarmError::Config("ca_file holds no certificate".into()));
                }
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        // ring is the workspace's provider (no aws-lc, no OpenSSL); its post-quantum gap is
        // accepted for the control-plane pull.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| FarmError::Config(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(timeout)
            .build()
            .map_err(|e| FarmError::Config(e.to_string()))?;
        Ok(Self {
            client,
            url,
            max: usize::try_from(cfg.max_document_bytes).unwrap_or(usize::MAX),
            token_file,
        })
    }
}

impl StateSource for HttpsSource {
    fn describe(&self) -> String {
        format!("control plane {}", self.url)
    }

    fn fetch(&self) -> BoxFuture<'_, Result<Vec<u8>, FarmError>> {
        Box::pin(self.get(&[]))
    }
}

impl HttpsSource {
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    /// One `GET` with the node token and `headers`, bounded in time and size.
    pub(crate) async fn get(&self, headers: &[(&str, String)]) -> Result<Vec<u8>, FarmError> {
        let answer = self.send(&self.url, headers, None, self.max).await?;
        let status = answer.status;
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(FarmError::NodeToken(format!(
                "the control plane refused this node's token (HTTP {})",
                status.as_u16()
            )));
        }
        if !status.is_success() {
            return Err(FarmError::Pull(format!("HTTP {status}")));
        }
        answer.body.ok_or_else(|| {
            FarmError::DesiredState(format!("document larger than {} bytes", self.max))
        })
    }

    /// One request to `url` (on the same control plane) with the node token, bounded in time:
    /// a `POST` of `body` when there is one, else a `GET`. The body of a success answer is
    /// read up to `max` bytes.
    pub(crate) async fn send(
        &self,
        url: &str,
        headers: &[(&str, String)],
        body: Option<Vec<u8>>,
        max: usize,
    ) -> Result<Answer, FarmError> {
        let token = read_node_token(&self.token_file)?;
        let mut auth = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| FarmError::NodeToken("not a valid header value".into()))?;
        auth.set_sensitive(true);
        drop(token);
        let mut request = match body {
            Some(body) => self.client.post(url).body(body),
            None => self.client.get(url),
        }
        .header(reqwest::header::AUTHORIZATION, auth);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let mut resp = request
            .send()
            .await
            .map_err(|e| FarmError::Pull(e.without_url().to_string()))?;
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let mut answer = Answer {
            status,
            retry_after,
            body: Some(Vec::new()),
        };
        // What an error answer says is not used.
        if !status.is_success() {
            return Ok(answer);
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| FarmError::Pull(format!("body: {}", e.without_url())))?
        {
            if body.len().saturating_add(chunk.len()) > max {
                answer.body = None;
                return Ok(answer);
            }
            body.extend_from_slice(&chunk);
        }
        answer.body = Some(body);
        Ok(answer)
    }
}

/// One answer of the control plane.
pub(crate) struct Answer {
    pub status: reqwest::StatusCode,
    /// `Retry-After`, in seconds, when the server named it so.
    pub retry_after: Option<u64>,
    /// The body of a success answer (empty for another); `None` when it is over the bound.
    pub body: Option<Vec<u8>>,
}

/// A verified desired state and the raw document it came from.
#[derive(Clone, Debug)]
pub struct Verified {
    /// The parsed state.
    pub state: DesiredState,
    /// The signed document bytes (kept as the last good copy).
    pub raw: Vec<u8>,
    /// Signing key.
    pub key_id: String,
}

/// Builds the pinned key set.
pub fn trusted_keys(cfg: &DesiredStateConfig) -> Result<TrustedKeys, FarmError> {
    let mut keys = TrustedKeys::new();
    for (id, hex_key) in &cfg.trusted_keys {
        keys.insert_hex(id.clone(), hex_key)
            .map_err(|e| FarmError::Config(format!("desired_state.trusted_keys.{id}: {e}")))?;
    }
    Ok(keys)
}

/// Verifies a signed document: signature first, then parse.
pub fn verify(bytes: &[u8], keys: &TrustedKeys, max: u64) -> Result<Verified, FarmError> {
    inspect(bytes, keys, max).map_err(|(_, e)| e)
}

/// [`verify`], saying also what kind of refusal it is.
fn inspect(
    bytes: &[u8],
    keys: &TrustedKeys,
    max: u64,
) -> Result<Verified, (DocumentFailure, FarmError)> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err((
            DocumentFailure::TooLarge,
            FarmError::DesiredState(format!("document larger than {max} bytes")),
        ));
    }
    let doc: SignedDocument = serde_json::from_slice(bytes).map_err(|e| {
        (
            DocumentFailure::Unreadable,
            FarmError::DesiredState(format!("not a signed document: {e}")),
        )
    })?;
    let state = DesiredState::verify(&doc, keys).map_err(|e| {
        let why = match e {
            SigningError::UnknownKey(_)
            | SigningError::MalformedSignature
            | SigningError::BadSignature
            | SigningError::MalformedKey(_) => DocumentFailure::BadSignature,
            SigningError::TooLarge { .. } => DocumentFailure::TooLarge,
            SigningError::KindMismatch { .. } | SigningError::Payload(_) => {
                DocumentFailure::Unreadable
            }
        };
        (why, FarmError::Signature(e.to_string()))
    })?;
    Ok(Verified {
        state,
        raw: bytes.to_vec(),
        key_id: doc.key_id,
    })
}

/// Which farm node the signed documents must be for.
#[derive(Debug)]
pub(crate) struct Audience {
    node: String,
    /// A verified document has named this node: one that names none is refused.
    named: AtomicBool,
}

impl Audience {
    pub(crate) fn new(node: &str) -> Self {
        Self {
            node: node.to_owned(),
            named: AtomicBool::new(false),
        }
    }

    /// Whether a verified document for `audience` is for this node; why not otherwise.
    pub(crate) fn admit(&self, audience: Option<&str>) -> Result<(), (DocumentFailure, String)> {
        match audience {
            Some(other) if other != self.node => Err((
                DocumentFailure::WrongNode,
                format!(
                    "the document is for node `{other}`; this node is `{}` (node.name)",
                    self.node
                ),
            )),
            Some(_) => {
                self.named.store(true, Ordering::Release);
                Ok(())
            }
            None if self.named.load(Ordering::Acquire) => Err((
                DocumentFailure::Unnamed,
                "the document does not name its node, and an earlier one did".to_owned(),
            )),
            None => Ok(()),
        }
    }
}

/// What a restart of the node would still know of the desired state, and why the last
/// document was not taken. The node tells the control plane it applies only what is kept.
#[derive(Debug, Default)]
pub(crate) struct DesiredStanding {
    /// The last good copy; `None` when the node has no state directory.
    path: Option<PathBuf>,
    inner: parking_lot::Mutex<Standing>,
}

#[derive(Debug, Default)]
struct Standing {
    applied: Option<u64>,
    /// The generation of the copy on disk.
    stored: Option<u64>,
    /// The applied document while it is not on disk.
    unsaved: Option<Vec<u8>>,
    /// The failure to write it was logged.
    logged: bool,
    /// Why the document of the first source was not taken.
    refused: Option<DocumentFailure>,
}

impl DesiredStanding {
    fn apply(&self, generation: u64, raw: &[u8]) {
        let mut s = self.inner.lock();
        s.applied = Some(generation);
        // The copy an earlier run stored is not written again.
        s.unsaved = (self.path.is_some() && s.stored != Some(generation)).then(|| raw.to_vec());
        self.write(&mut s);
    }

    /// Writes what is not on disk yet.
    pub(crate) fn store(&self) {
        self.write(&mut self.inner.lock());
    }

    fn write(&self, s: &mut Standing) {
        let (Some(path), Some(raw), Some(generation)) = (&self.path, &s.unsaved, s.applied) else {
            return;
        };
        match DiskStorage.write(path, raw) {
            Ok(()) => {
                if s.logged {
                    tracing::info!(generation, "desired state stored");
                }
                s.stored = Some(generation);
                s.unsaved = None;
                s.logged = false;
            }
            Err(e) => {
                if !s.logged {
                    tracing::error!(generation, error = %e, path = %path.display(), "the desired state is applied but not stored: a restart would not know it");
                }
                s.logged = true;
            }
        }
    }

    /// The generation the node applies and a restart would still know.
    pub(crate) fn confirmed(&self) -> Option<u64> {
        let s = self.inner.lock();
        let applied = s.applied?;
        if self.path.is_none() {
            return Some(applied);
        }
        s.stored.map(|g| g.min(applied))
    }

    /// What to tell the control plane beside it.
    pub(crate) fn problems(&self) -> Vec<DocumentFailure> {
        let s = self.inner.lock();
        s.unsaved
            .is_some()
            .then_some(DocumentFailure::NotStored)
            .into_iter()
            .chain(s.refused)
            .collect()
    }
}

/// Tracks the applied generation and the last good copy.
pub struct DesiredStateManager {
    sources: Vec<Arc<dyn StateSource>>,
    keys: TrustedKeys,
    max: u64,
    standing: Arc<DesiredStanding>,
    /// When the first source last delivered a document that verifies (Unix seconds; 0: never).
    last_pull: Arc<AtomicU64>,
    /// The node the documents must be for, once [`DesiredStateManager::for_node`] named it.
    audience: Option<Audience>,
    env: Arc<dyn Env>,
}

impl std::fmt::Debug for DesiredStateManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesiredStateManager")
            .field(
                "sources",
                &self
                    .sources
                    .iter()
                    .map(|s| s.describe())
                    .collect::<Vec<_>>(),
            )
            .field("applied_generation", &self.applied_generation())
            .finish_non_exhaustive()
    }
}

/// What a poll produced.
#[derive(Debug)]
pub enum PollOutcome {
    /// A new, verified state to apply.
    New(Box<Verified>),
    /// Same generation as applied: nothing to do.
    Unchanged,
}

impl DesiredStateManager {
    /// A manager for `cfg`; `state_dir` holds the last good copy.
    pub fn new(
        cfg: &DesiredStateConfig,
        state_dir: Option<&Path>,
        env: Arc<dyn Env>,
    ) -> Result<Self, FarmError> {
        let mut sources: Vec<Arc<dyn StateSource>> = Vec::new();
        if cfg.url.is_some() {
            sources.push(Arc::new(HttpsSource::new(cfg)?));
        }
        if let Some(file) = &cfg.file {
            sources.push(Arc::new(FileSource::new(file, cfg.max_document_bytes)));
        }
        Ok(Self::with_sources(
            sources,
            trusted_keys(cfg)?,
            cfg.max_document_bytes,
            state_dir,
            env,
        ))
    }

    /// A manager over explicit sources (tests, alternative transports).
    pub fn with_sources(
        sources: Vec<Arc<dyn StateSource>>,
        keys: TrustedKeys,
        max: u64,
        state_dir: Option<&Path>,
        env: Arc<dyn Env>,
    ) -> Self {
        Self {
            sources,
            keys,
            max,
            standing: Arc::new(DesiredStanding {
                path: state_dir.map(|d| d.join(LAST_GOOD_FILE)),
                inner: parking_lot::Mutex::default(),
            }),
            last_pull: Arc::default(),
            audience: None,
            env,
        }
    }

    /// Takes only documents for farm node `node` (see the module documentation). What the
    /// last good copy names counts as already seen.
    #[must_use]
    pub fn for_node(mut self, node: &str) -> Self {
        self.audience = Some(Audience::new(node));
        // Verifying the stored copy records that it named this node.
        let _ = self.load_last_good();
        self
    }

    fn admit(&self, v: Verified) -> Result<Verified, (DocumentFailure, FarmError)> {
        if let Some(audience) = &self.audience {
            audience
                .admit(v.state.audience.as_deref())
                .map_err(|(why, text)| (why, FarmError::DesiredState(text)))?;
        }
        Ok(v)
    }

    /// When the first source (the control plane, where there is one) last delivered a
    /// document that verifies, in Unix seconds; 0 until it has. Stays up to date.
    pub fn last_pull(&self) -> Arc<AtomicU64> {
        self.last_pull.clone()
    }

    /// The generation currently applied.
    pub fn applied_generation(&self) -> Option<u64> {
        self.standing.inner.lock().applied
    }

    /// What of it is kept, and why the last document was refused. Stays up to date.
    pub(crate) fn standing(&self) -> Arc<DesiredStanding> {
        self.standing.clone()
    }

    /// Why the document of the first source was not taken, or `None` once one is.
    fn refused(&self, why: Option<DocumentFailure>) {
        self.standing.inner.lock().refused = why;
    }

    /// Tries each source in turn and returns the first verified document. A signature
    /// failure is reported and the next source is tried. When none delivers, a refusal is
    /// returned before an unavailability: a later source that cannot be read does not turn
    /// a forged document into an outage.
    pub async fn fetch_verified(&self) -> Result<Verified, FarmError> {
        let mut failure: Option<FarmError> = None;
        for (index, s) in self.sources.iter().enumerate() {
            match s.fetch().await {
                // A refused or unusable node token is the operator's to fix: reported as
                // such, not hidden behind another source.
                Err(e @ FarmError::NodeToken(_)) => {
                    tracing::error!(source = %s.describe(), error = %e, "desired state pull refused");
                    return Err(e);
                }
                Ok(bytes) => {
                    match inspect(&bytes, &self.keys, self.max).and_then(|v| self.admit(v)) {
                        Ok(v) => {
                            if index == 0 {
                                let now = Timestamp::now(self.env.as_ref()).unix_nanos();
                                let seconds = u64::try_from(now / 1_000_000_000).unwrap_or(0);
                                self.last_pull.store(seconds, Ordering::Relaxed);
                                self.refused(None);
                            }
                            return Ok(v);
                        }
                        Err((why, e)) => {
                            tracing::error!(source = %s.describe(), error = %e, "desired state refused");
                            if index == 0 {
                                self.refused(Some(why));
                            }
                            failure = Some(e);
                        }
                    }
                }
                Err(e) => {
                    // A source says `DesiredState` of a document over its size limit.
                    if index == 0 && matches!(e, FarmError::DesiredState(_)) {
                        self.refused(Some(DocumentFailure::TooLarge));
                    }
                    tracing::warn!(source = %s.describe(), error = %e, "desired state unavailable");
                    if e.is_refusal() || !failure.as_ref().is_some_and(FarmError::is_refusal) {
                        failure = Some(e);
                    }
                }
            }
        }
        Err(failure.unwrap_or_else(|| {
            FarmError::DesiredState("no desired-state source configured".into())
        }))
    }

    /// The last good copy, re-verified.
    pub fn load_last_good(&self) -> Result<Option<Verified>, FarmError> {
        let Some(path) = &self.standing.path else {
            return Ok(None);
        };
        match std::fs::read(path) {
            Ok(bytes) => {
                let v = verify(&bytes, &self.keys, self.max)
                    .and_then(|v| self.admit(v).map_err(|(_, e)| e))?;
                self.standing.inner.lock().stored = Some(v.state.generation);
                Ok(Some(v))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(FarmError::io(path, e)),
        }
    }

    /// Fetches and screens a document against the applied generation.
    pub async fn poll(&self) -> Result<PollOutcome, FarmError> {
        let v = self.fetch_verified().await?;
        self.screen(v)
    }

    /// Refuses rollbacks; reports an unchanged generation.
    pub fn screen(&self, v: Verified) -> Result<PollOutcome, FarmError> {
        let applied = self.applied_generation();
        match applied {
            Some(g) if v.state.generation < g => {
                self.standing
                    .inner
                    .lock()
                    .refused
                    .get_or_insert(DocumentFailure::Outdated);
                Err(FarmError::DesiredState(format!(
                    "generation {} is older than the applied generation {g}: refused",
                    v.state.generation
                )))
            }
            Some(g) if v.state.generation == g => Ok(PollOutcome::Unchanged),
            _ => Ok(PollOutcome::New(Box::new(v))),
        }
    }

    /// Records `v` as applied and stores it as the last good copy. A copy that cannot be
    /// written is tried again at every poll.
    pub fn mark_applied(&self, v: &Verified) {
        self.standing.apply(v.state.generation, &v.raw);
    }

    /// Fleet issues of `state` as of now.
    pub fn issues(&self, state: &DesiredState) -> Vec<rsh_core::fleet::FleetIssue> {
        state.validate(Timestamp::now(self.env.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;
    use rsh_core::fleet::signing::{generate_signing_key, key_id_for};

    fn doc(generation: u64, env: &dyn Env) -> (Vec<u8>, TrustedKeys) {
        doc_for(generation, None, env)
    }

    /// The same `env` seed gives the same key.
    fn doc_for(generation: u64, node: Option<&str>, env: &dyn Env) -> (Vec<u8>, TrustedKeys) {
        let key = generate_signing_key(env);
        let vk = key.verifying_key();
        let id = key_id_for(&vk);
        let mut keys = TrustedKeys::new();
        keys.insert_hex(id.clone(), &hex::encode(vk.to_bytes()))
            .expect("key");
        let state = DesiredState {
            generation,
            issued_at: Timestamp::now(env),
            audience: node.map(str::to_owned),
            decoys: vec![],
            sensors: vec![],
            farm_nodes: vec![],
            twin_pools: vec![],
            twins_disabled: false,
            internal_ranges: vec![],
        };
        let signed = state.sign(&key, &id).expect("sign");
        (serde_json::to_vec(&signed).expect("json"), keys)
    }

    #[test]
    fn verifies_and_refuses_tampering_and_unknown_keys() {
        let env = TestEnv::new(1_772_366_400, 1);
        let (bytes, keys) = doc(3, &env);
        let v = verify(&bytes, &keys, 1 << 20).expect("verifies");
        assert_eq!(v.state.generation, 3);
        let tampered = String::from_utf8(bytes.clone())
            .expect("utf8")
            .replace("\\\"generation\\\":3", "\\\"generation\\\":4");
        assert!(matches!(
            verify(tampered.as_bytes(), &keys, 1 << 20),
            Err(FarmError::Signature(_))
        ));
        let (_, other_keys) = doc(3, &TestEnv::new(1_772_366_400, 2));
        assert!(matches!(
            verify(&bytes, &other_keys, 1 << 20),
            Err(FarmError::Signature(_))
        ));
        assert!(verify(&bytes, &keys, 10).is_err());
        assert!(verify(b"{not json", &keys, 1 << 20).is_err());
    }

    #[tokio::test]
    async fn what_the_last_good_copy_names_counts_as_seen() {
        let fresh = || TestEnv::new(1_772_366_400, 1);
        let (named, keys) = doc_for(2, Some("farm-a"), &fresh());
        let (unnamed, _) = doc_for(3, None, &fresh());
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(LAST_GOOD_FILE), named).expect("stored");
        let source = dir.path().join("desired.json");
        std::fs::write(&source, unnamed).expect("source");
        let manager = |node: &str| {
            DesiredStateManager::with_sources(
                vec![Arc::new(FileSource::new(&source, 1 << 20))],
                keys.clone(),
                1 << 20,
                Some(dir.path()),
                Arc::new(fresh()),
            )
            .for_node(node)
        };
        // As `--check` does: the source is asked before the stored copy is read.
        assert!(manager("farm-a").fetch_verified().await.is_err());
        // A copy for another node teaches nothing.
        assert!(manager("farm-b").fetch_verified().await.is_ok());
    }

    #[tokio::test]
    async fn every_refusal_has_its_code() {
        let env = TestEnv::new(1_772_366_400, 1);
        let (mine, keys) = doc_for(2, Some("farm-a"), &TestEnv::new(1_772_366_400, 1));
        let dir = tempfile::tempdir().expect("tempdir");
        let source = dir.path().join("desired.json");
        let manager = DesiredStateManager::with_sources(
            vec![Arc::new(FileSource::new(&source, 4096))],
            keys,
            4096,
            None,
            Arc::new(env),
        )
        .for_node("farm-a");
        let other = TestEnv::new(1_772_366_400, 2);
        let text = String::from_utf8(mine.clone()).expect("utf8");
        for (bytes, why) in [
            (
                doc_for(2, Some("farm-b"), &TestEnv::new(1_772_366_400, 1)).0,
                DocumentFailure::WrongNode,
            ),
            (
                doc_for(2, Some("farm-a"), &other).0,
                DocumentFailure::BadSignature,
            ),
            (b"{}".to_vec(), DocumentFailure::Unreadable),
            (vec![b' '; 5000], DocumentFailure::TooLarge),
        ] {
            std::fs::write(&source, bytes).expect("source");
            assert!(manager.poll().await.is_err(), "{why}");
            assert_eq!(manager.standing().problems(), [why]);
        }
        // Taken: nothing is wrong any more.
        std::fs::write(&source, &text).expect("source");
        let Ok(PollOutcome::New(v)) = manager.poll().await else {
            panic!("its own document");
        };
        manager.mark_applied(&v);
        assert!(manager.standing().problems().is_empty());
        let unnamed = doc_for(3, None, &TestEnv::new(1_772_366_400, 1)).0;
        std::fs::write(&source, unnamed).expect("source");
        assert!(manager.poll().await.is_err());
        assert_eq!(manager.standing().problems(), [DocumentFailure::Unnamed]);
        let older = doc_for(1, Some("farm-a"), &TestEnv::new(1_772_366_400, 1)).0;
        std::fs::write(&source, older).expect("source");
        assert!(manager.poll().await.is_err());
        assert_eq!(manager.standing().problems(), [DocumentFailure::Outdated]);
    }

    #[test]
    fn rollback_is_refused_and_same_generation_is_unchanged() {
        let env = Arc::new(TestEnv::new(1_772_366_400, 1));
        let (bytes, keys) = doc(5, env.as_ref());
        let m = DesiredStateManager::with_sources(vec![], keys.clone(), 1 << 20, None, env.clone());
        let v = verify(&bytes, &keys, 1 << 20).expect("v");
        m.mark_applied(&v);
        assert!(matches!(m.screen(v.clone()), Ok(PollOutcome::Unchanged)));
        let mut older = v.clone();
        older.state.generation = 4;
        assert!(m.screen(older).is_err());
        let mut newer = v;
        newer.state.generation = 6;
        assert!(matches!(m.screen(newer), Ok(PollOutcome::New(_))));
    }
}
