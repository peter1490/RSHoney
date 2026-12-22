//! Fetch proxy: the single, policy-controlled path by which a twin's download may be
//! retrieved from the real internet.
//!
//! Order of checks for every fetch: master switch → session and decoy selectors → URL
//! (scheme, credentials stripped, query) → rate and per-session quota → then, for **every
//! hop** including redirects: host name rules → port → resolution → [`guard::check_address`]
//! and `deny_cidrs` on **every** resolved address (one forbidden address refuses the hop) →
//! connection to exactly a checked address through the [`Dialer`]. Requests carry only the
//! egress identity's headers: no cookie, credential, referrer or forwarded header of the twin
//! ever leaves. A fresh object in the response [`cache`] answers instead of the hops (after
//! the session quota, without taking a rate token).
//!
//! # The way out
//!
//! Where the connections go is not part of the policy but of the node: see [`upstream`].
//! Without a configured way out every fetch is refused ([`FetchRefusal::NoEgress`]).
//!
//! # Policy per decoy
//!
//! Besides the node policy ([`FetchProxy::set_policy`]), a policy may be installed per decoy
//! (the session group a fetch belongs to: [`FetchProxy::set_decoy_policy`],
//! [`FetchProxy::set_decoy_policies`]). A fetch is governed by the policy of its session's
//! decoy when there is one ([`PolicyScope::Decoy`]), bounded by the node policy
//! ([`FetchPolicy::bounded_by`]: its master switch, selectors, deny lists, ports, query and
//! certificate rules hold for every decoy); otherwise — a session whose decoy has no
//! policy of its own, or a fetch that cannot be attributed to a session — by the **strictest**
//! policy, the intersection of the node policy and every decoy policy
//! ([`FetchPolicy::strictest`], [`PolicyScope::Fallback`]); with no decoy policy installed
//! that is the node policy itself, as before. A decoy policy's own `decoys` and `sessions`
//! selectors still apply. Rate tokens are taken from the scope's bucket and from a node-wide
//! bucket sized by the node policy's `rate_per_minute` and `burst`, so the node policy stays
//! the ceiling. Cached objects are kept per scope and dropped when the scope's policy changes.

pub mod cache;
pub mod guard;
pub mod policy;
pub mod upstream;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use parking_lot::{Mutex, RwLock};
use rsh_base::{BoxFuture, BoxedIo, Env};
use rustls::ClientConfig;
use rustls::client::Resumption;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use url::{Host, Position, Url};

use crate::config::ConfigError;
use crate::events::{Answer, EventContext, FakeNetEvent, FetchHop, FetchRecord, SessionTag};
use crate::sinks::{Artifact, ArtifactKind, ArtifactSink, FakeNetObserver};
use crate::util::sha256_hex;

pub use guard::{ForbiddenAddress, ForbiddenRange, check_address};
pub use policy::{EgressIdentity, FetchPolicy, Selector};
pub use upstream::{ConnectProxy, FetchUpstream, Resolution};

use upstream::{Egress, Target};

/// Which policy governed a fetch.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum PolicyScope {
    /// The policy installed for the decoy the fetch's session belongs to.
    Decoy { decoy: String },
    /// The strictest policy (node policy narrowed by every decoy policy): the session's
    /// decoy has no policy of its own, or the fetch has no session.
    Fallback,
}

impl PolicyScope {
    /// Key of the scope's rate bucket and cache entries.
    fn key(&self) -> String {
        match self {
            Self::Decoy { decoy } => format!("d\u{0}{decoy}\u{0}"),
            Self::Fallback => "f\u{0}".to_owned(),
        }
    }
}

/// Most decoy policies installed at once.
pub const MAX_DECOY_POLICIES: usize = 65_536;

/// Node policy, decoy policies, and the strictest of them all.
#[derive(Debug)]
struct Policies {
    node: Arc<FetchPolicy>,
    by_decoy: BTreeMap<String, Arc<FetchPolicy>>,
    /// `by_decoy` bounded by the node policy: what a fetch is actually held to.
    effective: BTreeMap<String, Arc<FetchPolicy>>,
    strictest: Arc<FetchPolicy>,
}

impl Policies {
    fn new(node: FetchPolicy) -> Self {
        let node = Arc::new(node);
        Self {
            strictest: Arc::clone(&node),
            node,
            by_decoy: BTreeMap::new(),
            effective: BTreeMap::new(),
        }
    }

    fn recompute(&mut self) {
        self.effective = self
            .by_decoy
            .iter()
            .map(|(d, p)| (d.clone(), Arc::new(p.bounded_by(&self.node))))
            .collect();
        let mut acc: Option<FetchPolicy> = None;
        for p in self.by_decoy.values() {
            acc = Some(match acc {
                None => self.node.strictest(p),
                Some(a) => a.strictest(p),
            });
        }
        self.strictest = match acc {
            Some(a) => Arc::new(a),
            None => Arc::clone(&self.node),
        };
    }

    fn select(&self, session: Option<&SessionTag>) -> (PolicyScope, Arc<FetchPolicy>) {
        if let Some(tag) = session
            && let Some(p) = self.effective.get(&tag.decoy_id)
        {
            return (
                PolicyScope::Decoy {
                    decoy: tag.decoy_id.clone(),
                },
                Arc::clone(p),
            );
        }
        (PolicyScope::Fallback, Arc::clone(&self.strictest))
    }
}

/// Resolves host names for real-internet fetches (never the sinkhole).
pub trait Resolver: Send + Sync + 'static {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>>;
}

/// The operating system's resolver.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, 0u16)).await?;
            Ok(addrs.map(|a| a.ip()).collect())
        })
    }
}

/// A fixed table of names, for tests and air-gapped set-ups.
#[derive(Clone, Debug, Default)]
pub struct StaticResolver {
    map: HashMap<String, Vec<IpAddr>>,
}

impl StaticResolver {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `host → addrs`.
    pub fn with(mut self, host: &str, addrs: &[IpAddr]) -> Self {
        self.map.insert(host.to_ascii_lowercase(), addrs.to_vec());
        self
    }
}

impl Resolver for StaticResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
        let res = self
            .map
            .get(&host.to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such host"));
        Box::pin(async move { res })
    }
}

/// Opens TCP connections for the fetch proxy. It is handed an address that already passed
/// the forbidden-address check and **must connect to exactly that address**.
pub trait Dialer: Send + Sync + 'static {
    fn dial<'a>(
        &'a self,
        target: SocketAddr,
        bind: Option<IpAddr>,
        timeout: Duration,
    ) -> BoxFuture<'a, std::io::Result<BoxedIo>>;
}

/// Connects directly, binding the egress address when configured.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectDialer;

impl Dialer for DirectDialer {
    fn dial<'a>(
        &'a self,
        target: SocketAddr,
        bind: Option<IpAddr>,
        timeout: Duration,
    ) -> BoxFuture<'a, std::io::Result<BoxedIo>> {
        Box::pin(async move {
            let socket = if target.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            if let Some(local) = bind {
                socket.bind(SocketAddr::new(local, 0))?;
            }
            let stream = tokio::time::timeout(timeout, socket.connect(target))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout")
                })??;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as BoxedIo)
        })
    }
}

/// Why a fetch was refused or failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum FetchRefusal {
    Disabled,
    /// No proxy is configured and direct fetching has not been allowed.
    NoEgress,
    UnknownSession,
    DecoyNotAllowed {
        decoy: String,
    },
    SessionNotAllowed {
        session: String,
    },
    BadUrl {
        detail: String,
    },
    SchemeNotAllowed {
        scheme: String,
    },
    PortNotAllowed {
        port: u16,
    },
    HostDenied {
        host: String,
        detail: String,
    },
    QueryNotAllowed,
    ForbiddenAddress {
        host: String,
        address: IpAddr,
        range: ForbiddenRange,
    },
    AddressDenied {
        host: String,
        address: IpAddr,
    },
    NoAddresses {
        host: String,
    },
    ResolveFailed {
        host: String,
        detail: String,
    },
    RateLimited,
    SessionQuotaExceeded,
    TooManySessions,
    Connect {
        detail: String,
    },
    Tls {
        detail: String,
    },
    Http {
        detail: String,
    },
    TooLarge {
        limit: u64,
    },
    TooManyRedirects,
    Timeout,
}

impl fmt::Display for FetchRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("fetch proxy disabled"),
            Self::NoEgress => f.write_str("no egress path configured"),
            Self::UnknownSession => f.write_str("client has no known session"),
            Self::DecoyNotAllowed { decoy } => write!(f, "decoy {decoy} may not fetch"),
            Self::SessionNotAllowed { session } => write!(f, "session {session} may not fetch"),
            Self::BadUrl { detail } => write!(f, "bad URL: {detail}"),
            Self::SchemeNotAllowed { scheme } => write!(f, "scheme {scheme} not allowed"),
            Self::PortNotAllowed { port } => write!(f, "port {port} not allowed"),
            Self::HostDenied { host, detail } => write!(f, "host {host} denied: {detail}"),
            Self::QueryNotAllowed => f.write_str("URL query not allowed"),
            Self::ForbiddenAddress {
                host,
                address,
                range,
            } => write!(
                f,
                "{host} resolves to forbidden address {address} ({range})"
            ),
            Self::AddressDenied { host, address } => {
                write!(f, "{host} resolves to denied address {address}")
            }
            Self::NoAddresses { host } => write!(f, "{host} has no address"),
            Self::ResolveFailed { host, detail } => write!(f, "resolving {host} failed: {detail}"),
            Self::RateLimited => f.write_str("global fetch rate exceeded"),
            Self::SessionQuotaExceeded => f.write_str("session fetch quota exceeded"),
            Self::TooManySessions => f.write_str("too many sessions tracked"),
            Self::Connect { detail } => write!(f, "connect failed: {detail}"),
            Self::Tls { detail } => write!(f, "TLS failed: {detail}"),
            Self::Http { detail } => write!(f, "HTTP failed: {detail}"),
            Self::TooLarge { limit } => write!(f, "body over {limit} bytes"),
            Self::TooManyRedirects => f.write_str("too many redirects"),
            Self::Timeout => f.write_str("fetch timed out"),
        }
    }
}

/// A fetch requested on behalf of a twin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchRequest {
    pub url: String,
    pub session: Option<SessionTag>,
    pub client: SocketAddr,
}

/// Content retrieved from the origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchedObject {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub reason: String,
    pub content_type: Option<String>,
    /// Origin headers safe to replay to the twin (type, disposition, validators).
    pub replay_headers: Vec<(String, String)>,
    pub body: Bytes,
    pub sha256: String,
}

/// Result of a fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchOutcome {
    Fetched(FetchedObject),
    Refused(FetchRefusal),
}

/// Failure to build the fetch proxy.
#[derive(Debug, thiserror::Error)]
pub enum FetchSetupError {
    #[error("{0}")]
    Config(#[from] ConfigError),
    #[error("TLS client configuration: {0}")]
    Tls(String),
}

#[derive(Debug, Default)]
struct Usage {
    fetches: u32,
    bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Option<Duration>,
}

impl Bucket {
    fn full(policy: &FetchPolicy) -> Self {
        Self {
            tokens: f64::from(policy.burst.max(1)),
            last: None,
        }
    }

    /// Refills at `policy`'s rate up to its burst.
    fn refill(&mut self, policy: &FetchPolicy, now: Duration) {
        let capacity = f64::from(policy.burst.max(1));
        let rate_per_sec = f64::from(policy.rate_per_minute) / 60.0;
        if let Some(last) = self.last {
            let dt = now.saturating_sub(last).as_secs_f64();
            self.tokens = (self.tokens + dt * rate_per_sec).min(capacity);
        } else {
            self.tokens = self.tokens.min(capacity);
        }
        self.last = Some(now);
    }
}

#[derive(Debug)]
struct Quota {
    /// Node-wide bucket, sized by the node policy.
    node: Bucket,
    /// One bucket per policy scope other than the node's ([`PolicyScope::key`]).
    scopes: HashMap<String, Bucket>,
    sessions: HashMap<String, Usage>,
}

/// The fetch proxy.
pub struct FetchProxy {
    policies: RwLock<Policies>,
    resolver: Arc<dyn Resolver>,
    dialer: Arc<dyn Dialer>,
    artifacts: Arc<dyn ArtifactSink>,
    observer: Arc<dyn FakeNetObserver>,
    env: Arc<dyn Env>,
    tls_verify: Arc<ClientConfig>,
    tls_any: Arc<ClientConfig>,
    quota: Mutex<Quota>,
    cache: Mutex<cache::FetchCache>,
    egress: Egress,
    /// Told of every policy change, so that fetches under way look again.
    changed: watch::Sender<()>,
}

impl fmt::Debug for FetchProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let p = self.policies.read();
        f.debug_struct("FetchProxy")
            .field("policy", &p.node)
            .field("decoy_policies", &p.by_decoy.len())
            .finish_non_exhaustive()
    }
}

/// Accepts any server certificate (used only when the policy disables verification;
/// signatures are still checked so that the handshake is well-formed).
#[derive(Debug)]
struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_config(verify: bool) -> Result<Arc<ClientConfig>, FetchSetupError> {
    let provider = Arc::new(crate::tls::ring_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| FetchSetupError::Tls(e.to_string()))?;
    let mut config = if verify {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
            .with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    // No session resumption: fetches must not be linkable to one another.
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The record of one fetch, written when it is dropped: a fetch that left the farm leaves a
/// record however it ends, the connection it was for being cut included.
struct Recording<'a> {
    observer: &'a dyn FakeNetObserver,
    env: &'a dyn Env,
    ctx: EventContext,
    requested_url: String,
    scope: PolicyScope,
    started: Duration,
    hops: Vec<FetchHop>,
    cached: bool,
    /// Unset while the fetch is under way.
    answer: Option<(Answer, Option<String>)>,
}

impl Recording<'_> {
    fn fetched(&mut self, obj: &FetchedObject) {
        self.answer = Some((
            Answer::Fetched {
                url: obj.url.clone(),
                final_url: obj.final_url.clone(),
                status: obj.status,
                sha256: obj.sha256.clone(),
                size: obj.body.len() as u64,
            },
            obj.content_type.clone(),
        ));
    }

    /// Says on the hop under way why it was given up.
    fn abandon(&mut self, why: &str) {
        if let Some(h) = self.hops.last_mut()
            && h.error.is_none()
        {
            h.error = Some(why.to_owned());
        }
    }
}

impl Drop for Recording<'_> {
    fn drop(&mut self) {
        let (answer, content_type) = match self.answer.take() {
            Some(a) => a,
            None => {
                let reason = "abandoned before it finished: what it was for ended".to_owned();
                self.abandon(&reason);
                (Answer::Refused { reason }, None)
            }
        };
        let mut ctx = self.ctx.clone();
        ctx.time_unix_ms = crate::util::unix_millis(self.env);
        let elapsed = self.env.monotonic().saturating_sub(self.started);
        self.observer.on_event(FakeNetEvent::Fetch(FetchRecord {
            ctx,
            requested_url: std::mem::take(&mut self.requested_url),
            hops: std::mem::take(&mut self.hops),
            answer,
            content_type,
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            cached: self.cached,
            policy: Some(self.scope.clone()),
        }));
    }
}

/// What governs one fetch.
struct Call<'a> {
    policy: &'a FetchPolicy,
    node: &'a FetchPolicy,
    scope: &'a PolicyScope,
    /// Cache generation when the policy was read.
    generation: u64,
}

/// What a fetch takes from the quotas.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Spend {
    /// A fetch that leaves the farm: a rate token and the largest body it may bring.
    Fetch,
    /// An object answered from the cache.
    CacheHit(u64),
}

enum HopResult {
    Redirect(Url),
    Final(FetchedObject),
}

const REPLAY_HEADERS: [&str; 6] = [
    "content-type",
    "content-disposition",
    "content-language",
    "last-modified",
    "etag",
    "cache-control",
];

fn strip_url(url: &mut Url) {
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_fragment(None);
}

/// Resolved addresses considered (and recorded) per hop; every one of them is checked.
const MAX_RESOLVED: usize = 16;

impl FetchProxy {
    /// Builds a proxy with `policy` (validated). `resolver` looks names up and `dialer` opens
    /// the TCP connections; results are stored in `artifacts` and reported to `observer`.
    /// The new proxy has no way out and refuses every fetch until [`Self::with_upstream`].
    pub fn new(
        policy: FetchPolicy,
        resolver: Arc<dyn Resolver>,
        dialer: Arc<dyn Dialer>,
        artifacts: Arc<dyn ArtifactSink>,
        observer: Arc<dyn FakeNetObserver>,
        env: Arc<dyn Env>,
    ) -> Result<Self, FetchSetupError> {
        policy.validate()?;
        let node = Bucket::full(&policy);
        Ok(Self {
            policies: RwLock::new(Policies::new(policy)),
            resolver,
            dialer,
            artifacts,
            observer,
            env,
            tls_verify: client_config(true)?,
            tls_any: client_config(false)?,
            quota: Mutex::new(Quota {
                node,
                scopes: HashMap::new(),
                sessions: HashMap::new(),
            }),
            cache: Mutex::new(cache::FetchCache::default()),
            egress: Egress::Refuse,
            changed: watch::Sender::new(()),
        })
    }

    /// Sets the way out. A proxy's credentials file is read here; an unreadable or
    /// malformed one is an error.
    pub fn with_upstream(mut self, upstream: &FetchUpstream) -> Result<Self, ConfigError> {
        self.egress = Egress::load(upstream)?;
        Ok(self)
    }

    /// The current node policy.
    pub fn policy(&self) -> Arc<FetchPolicy> {
        Arc::clone(&self.policies.read().node)
    }

    /// Replaces the node policy. It takes effect at once: a fetch under way that the new
    /// policy does not allow (switched off, its decoy or session no longer selected, its
    /// destination now denied) is abandoned, body transfer included; one it narrows follows
    /// the narrower rules from its next hop. A widening applies to later fetches only.
    pub fn set_policy(&self, policy: FetchPolicy) -> Result<(), ConfigError> {
        policy.validate()?;
        let mut p = self.policies.write();
        p.node = Arc::new(policy);
        p.recompute();
        // Nothing fetched under the previous policy is served under the new one (nor cached
        // by a fetch still running under it: the cache generation moves on).
        self.cache.lock().clear();
        drop(p);
        self.changed.send_replace(());
        Ok(())
    }

    /// Installs (or replaces) the policy of the fetches of `decoy`'s sessions. Takes effect
    /// at once, on fetches under way as [`set_policy`](Self::set_policy) does; objects cached for the decoy and for the fallback
    /// are dropped. Refused when the policy is invalid or [`MAX_DECOY_POLICIES`] are
    /// installed already.
    pub fn set_decoy_policy(&self, decoy: &str, policy: FetchPolicy) -> Result<(), ConfigError> {
        policy.validate()?;
        let mut p = self.policies.write();
        if !p.by_decoy.contains_key(decoy) && p.by_decoy.len() >= MAX_DECOY_POLICIES {
            return Err(ConfigError::new(format!(
                "fetch: at most {MAX_DECOY_POLICIES} decoy policies"
            )));
        }
        p.by_decoy.insert(decoy.to_owned(), Arc::new(policy));
        p.recompute();
        self.drop_scope(&PolicyScope::Decoy {
            decoy: decoy.to_owned(),
        });
        drop(p);
        self.changed.send_replace(());
        Ok(())
    }

    /// Removes the policy of `decoy`: its sessions' fetches fall back to the strictest
    /// policy. Returns whether one was installed.
    pub fn remove_decoy_policy(&self, decoy: &str) -> bool {
        let mut p = self.policies.write();
        let removed = p.by_decoy.remove(decoy).is_some();
        if removed {
            p.recompute();
            let scope = PolicyScope::Decoy {
                decoy: decoy.to_owned(),
            };
            self.quota.lock().scopes.remove(&scope.key());
            self.drop_scope(&scope);
        }
        drop(p);
        self.changed.send_replace(());
        removed
    }

    /// Replaces every decoy policy at once (all are validated first; on error nothing
    /// changes). The cache is emptied.
    pub fn set_decoy_policies(
        &self,
        policies: BTreeMap<String, FetchPolicy>,
    ) -> Result<(), ConfigError> {
        if policies.len() > MAX_DECOY_POLICIES {
            return Err(ConfigError::new(format!(
                "fetch: at most {MAX_DECOY_POLICIES} decoy policies"
            )));
        }
        for (decoy, policy) in &policies {
            policy
                .validate()
                .map_err(|e| ConfigError::new(format!("fetch policy of decoy {decoy}: {e}")))?;
        }
        {
            let mut p = self.policies.write();
            p.by_decoy = policies
                .into_iter()
                .map(|(d, policy)| (d, Arc::new(policy)))
                .collect();
            p.recompute();
            let keep: std::collections::HashSet<String> = p
                .by_decoy
                .keys()
                .map(|d| PolicyScope::Decoy { decoy: d.clone() }.key())
                .collect();
            self.quota
                .lock()
                .scopes
                .retain(|k, _| keep.contains(k) || *k == PolicyScope::Fallback.key());
            self.cache.lock().clear();
        }
        self.changed.send_replace(());
        Ok(())
    }

    /// The policy installed for `decoy`, if any (as installed: not bounded by the node's).
    pub fn decoy_policy(&self, decoy: &str) -> Option<Arc<FetchPolicy>> {
        self.policies.read().by_decoy.get(decoy).cloned()
    }

    /// The strictest policy: the node policy narrowed by every decoy policy (the node
    /// policy itself when no decoy policy is installed).
    pub fn strictest_policy(&self) -> Arc<FetchPolicy> {
        Arc::clone(&self.policies.read().strictest)
    }

    /// The policy a fetch of `session` is governed by, and its scope.
    pub fn policy_for(&self, session: Option<&SessionTag>) -> (PolicyScope, Arc<FetchPolicy>) {
        self.policies.read().select(session)
    }

    /// Whether the node policy's master switch is on (with it off, nothing fetches).
    pub fn is_enabled(&self) -> bool {
        let p = self.policies.read();
        p.node.enabled
    }

    /// Whether the policy governing a fetch of `session` has its master switch on.
    pub fn is_enabled_for(&self, session: Option<&SessionTag>) -> bool {
        self.policy_for(session).1.enabled
    }

    /// Drops cached objects of `scope` and of the fallback (whose policy depends on every
    /// decoy policy).
    fn drop_scope(&self, scope: &PolicyScope) {
        let mut c = self.cache.lock();
        c.remove_prefix(&scope.key());
        c.remove_prefix(&PolicyScope::Fallback.key());
    }

    /// Forgets the quota usage of a finished session.
    pub fn forget_session(&self, session_id: &str) {
        self.quota.lock().sessions.remove(session_id);
    }

    /// Fetches `req.url` if policy allows, stores the body, and reports a [`FetchRecord`].
    /// The record is written however the fetch ends, the future being dropped included.
    pub async fn fetch(&self, req: FetchRequest, ctx: &EventContext) -> FetchOutcome {
        // Before the policy is read: no change after this is missed.
        let mut changed = self.changed.subscribe();
        let (scope, policy, node, generation) = {
            let p = self.policies.read();
            let (scope, policy) = p.select(req.session.as_ref());
            // Read under the lock: a later policy change moves the generation on.
            let generation = self.cache.lock().generation();
            (scope, policy, Arc::clone(&p.node), generation)
        };
        let mut record = Recording {
            observer: self.observer.as_ref(),
            env: self.env.as_ref(),
            ctx: ctx.clone(),
            requested_url: req.url.clone(),
            scope: scope.clone(),
            started: self.env.monotonic(),
            hops: Vec::new(),
            cached: false,
            answer: None,
        };
        let call = Call {
            policy: &policy,
            node: &node,
            scope: &scope,
            generation,
        };
        let result = self.run(call, &req, &mut record, &mut changed).await;
        match &result {
            Ok(obj) => record.fetched(obj),
            Err(refusal) => {
                record.answer = Some((
                    Answer::Refused {
                        reason: refusal.to_string(),
                    },
                    None,
                ));
            }
        }
        drop(record);
        match result {
            Ok(obj) => FetchOutcome::Fetched(obj),
            Err(r) => FetchOutcome::Refused(r),
        }
    }

    /// Resolves when a policy change no longer allows a fetch of `session` at `url`,
    /// connected (or about to connect) to `peer`.
    async fn withdrawn(
        &self,
        changed: &mut watch::Receiver<()>,
        session: &SessionTag,
        url: &Url,
        peer: &Mutex<Option<IpAddr>>,
    ) -> FetchRefusal {
        loop {
            if changed.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
            let now = self.policy_for(Some(session)).1;
            let peer = *peer.lock();
            if let Err(why) = still_allowed(&now, session, url, peer) {
                return why;
            }
        }
    }

    async fn run(
        &self,
        call: Call<'_>,
        req: &FetchRequest,
        record: &mut Recording<'_>,
        changed: &mut watch::Receiver<()>,
    ) -> Result<FetchedObject, FetchRefusal> {
        let Call {
            policy,
            node,
            scope,
            generation,
        } = call;
        if !policy.enabled {
            return Err(FetchRefusal::Disabled);
        }
        let session = req.session.as_ref().ok_or(FetchRefusal::UnknownSession)?;
        selected(policy, session)?;
        let mut url = Url::parse(&req.url).map_err(|e| FetchRefusal::BadUrl {
            detail: e.to_string(),
        })?;
        strip_url(&mut url);
        check_scheme_and_query(policy, &url)?;
        // Before any quota is spent or any name looked up.
        if matches!(self.egress, Egress::Refuse) {
            return Err(FetchRefusal::NoEgress);
        }
        // Objects are cached per scope: one fetched under a decoy's policy is never served
        // under another's.
        let key = format!("{}{}", scope.key(), url);
        let hit = {
            let mut cache = self.cache.lock();
            // After a policy change this fetch no longer matches what the cache holds.
            (cache.generation() == generation)
                .then(|| cache.get(&policy.cache, &key, self.env.monotonic()))
                .flatten()
        };
        if let Some(mut obj) = hit {
            let size = obj.body.len() as u64;
            self.reserve_with(
                policy,
                node,
                scope,
                &session.session_id,
                Spend::CacheHit(size),
            )?;
            obj.url = req.url.clone();
            record.cached = true;
            record.fetched(&obj);
            // Stored again so the payload is linked to this session too.
            self.store_payload(req, &obj).await;
            return Ok(obj);
        }
        // The bytes this fetch may take are charged now, so that fetches running side by
        // side cannot each spend the same remainder; what is not used is given back.
        let limit = self.reserve_with(policy, node, scope, &session.session_id, Spend::Fetch)?;
        let timeout = Duration::from_millis(policy.timeout_ms);
        let original = url.to_string();
        let result = tokio::time::timeout(timeout, async {
            let mut current = url;
            let mut redirects: u8 = 0;
            loop {
                // The policy as it is now on top of the one the fetch started under: a change
                // narrows the fetch at once and never widens it.
                // Ports, names and addresses are checked by the hop, which records them.
                let now = self.policy_for(Some(session)).1.strictest(policy);
                selected(&now, session)?;
                check_scheme_and_query(&now, &current)?;
                let peer = Mutex::new(None);
                let step = tokio::select! {
                    biased;
                    why = self.withdrawn(changed, session, &current, &peer) => {
                        record.abandon(&why.to_string());
                        Err(why)
                    }
                    step = self.hop(
                        &now,
                        session,
                        &current,
                        limit.min(now.max_bytes),
                        &mut record.hops,
                        &peer,
                    ) => step,
                };
                match step? {
                    HopResult::Final(mut obj) => {
                        obj.url = original.clone();
                        return Ok(obj);
                    }
                    HopResult::Redirect(next) => {
                        if redirects >= now.max_redirects {
                            return Err(FetchRefusal::TooManyRedirects);
                        }
                        redirects = redirects.saturating_add(1);
                        check_scheme_and_query(policy, &next)?;
                        current = next;
                    }
                }
            }
        })
        .await
        .unwrap_or(Err(FetchRefusal::Timeout));
        let used = result.as_ref().map_or(0, |o| o.body.len() as u64);
        {
            let mut q = self.quota.lock();
            if let Some(u) = q.sessions.get_mut(&session.session_id) {
                u.bytes = u.bytes.saturating_sub(limit.saturating_sub(used));
            }
        }
        let obj = result?;
        record.fetched(&obj);
        {
            let mut cache = self.cache.lock();
            // Not kept when the policy changed while it was being fetched.
            if cache.generation() == generation {
                cache.put(&policy.cache, key, &obj, self.env.monotonic());
            }
        }
        self.store_payload(req, &obj).await;
        Ok(obj)
    }

    async fn store_payload(&self, req: &FetchRequest, obj: &FetchedObject) {
        let artifact = Artifact {
            sha256: obj.sha256.clone(),
            bytes: obj.body.clone(),
            kind: ArtifactKind::FetchedPayload {
                url: obj.url.clone(),
                final_url: obj.final_url.clone(),
                status: obj.status,
                content_type: obj.content_type.clone(),
            },
            session: req.session.clone(),
            client: req.client,
        };
        // On a task of its own: what came from outside is kept even when the connection it
        // was for ends now.
        let sink = Arc::clone(&self.artifacts);
        let stored = tokio::spawn(async move {
            if let Err(e) = sink.store(artifact).await {
                tracing::warn!(error = %e, "fetched payload could not be stored");
            }
        });
        let _ = stored.await;
    }

    /// Takes a session fetch, its bytes and, for a fetch that leaves the farm, a rate token
    /// from the scope's bucket and from the node-wide bucket; returns the bytes charged to
    /// the session. The scope's bucket follows `policy`, the node's follows `node`; when no
    /// decoy policy is installed the fallback scope *is* the node and one token is taken.
    fn reserve_with(
        &self,
        policy: &FetchPolicy,
        node: &FetchPolicy,
        scope: &PolicyScope,
        session_id: &str,
        spend: Spend,
    ) -> Result<u64, FetchRefusal> {
        let now = self.env.monotonic();
        // The fallback with no decoy policy installed is the node policy itself (same object).
        let scoped = !std::ptr::eq(policy, node);
        let mut guard = self.quota.lock();
        let q = &mut *guard;
        q.node.refill(node, now);
        let scope_key = scope.key();
        if scoped {
            q.scopes
                .entry(scope_key.clone())
                .or_insert_with(|| Bucket::full(policy))
                .refill(policy, now);
        }
        if !q.sessions.contains_key(session_id) && q.sessions.len() >= policy.max_tracked_sessions {
            return Err(FetchRefusal::TooManySessions);
        }
        let (fetches, bytes) = q
            .sessions
            .get(session_id)
            .map(|u| (u.fetches, u.bytes))
            .unwrap_or((0, 0));
        if fetches >= policy.max_fetches_per_session || bytes >= policy.max_bytes_per_session {
            return Err(FetchRefusal::SessionQuotaExceeded);
        }
        let remaining = policy.max_bytes_per_session.saturating_sub(bytes);
        let charge = match spend {
            Spend::Fetch => policy.max_bytes.min(remaining),
            Spend::CacheHit(size) if size <= policy.max_bytes.min(remaining) => size,
            Spend::CacheHit(_) => return Err(FetchRefusal::SessionQuotaExceeded),
        };
        if spend == Spend::Fetch {
            let scope_tokens = if scoped {
                q.scopes.get(&scope_key).map_or(0.0, |b| b.tokens)
            } else {
                f64::INFINITY
            };
            if q.node.tokens < 1.0 || scope_tokens < 1.0 {
                return Err(FetchRefusal::RateLimited);
            }
            q.node.tokens -= 1.0;
            if scoped && let Some(b) = q.scopes.get_mut(&scope_key) {
                b.tokens -= 1.0;
            }
        }
        let usage = q.sessions.entry(session_id.to_owned()).or_default();
        usage.fetches = usage.fetches.saturating_add(1);
        usage.bytes = usage.bytes.saturating_add(charge);
        Ok(charge)
    }

    /// The host of a hop and what it may be reached at, after every check the farm can make.
    async fn resolve_checked(
        &self,
        policy: &FetchPolicy,
        url: &Url,
        port: u16,
        hops: &mut [FetchHop],
    ) -> Result<(String, Vec<Target>), FetchRefusal> {
        let (host_text, addrs) = match url.host() {
            Some(Host::Domain(d)) => {
                let host = d.to_ascii_lowercase();
                guard::check_host_name(&host).map_err(|detail| FetchRefusal::HostDenied {
                    host: host.clone(),
                    detail,
                })?;
                if let Some(p) = policy.deny_hosts.iter().find(|p| p.matches(&host)) {
                    return Err(FetchRefusal::HostDenied {
                        host,
                        detail: format!("policy deny_hosts {p}"),
                    });
                }
                // The proxy looks the name up; the farm does not.
                if self.egress.proxy_resolves() {
                    return Ok((host.clone(), vec![Target::Name(host, port)]));
                }
                let addrs = self.resolver.resolve(&host).await.map_err(|e| {
                    FetchRefusal::ResolveFailed {
                        host: host.clone(),
                        detail: e.to_string(),
                    }
                })?;
                (host, addrs)
            }
            Some(Host::Ipv4(a)) => (a.to_string(), vec![IpAddr::V4(a)]),
            Some(Host::Ipv6(a)) => (a.to_string(), vec![IpAddr::V6(a)]),
            None => {
                return Err(FetchRefusal::BadUrl {
                    detail: "no host".into(),
                });
            }
        };
        if let Some(h) = hops.last_mut() {
            h.resolved = addrs.iter().take(MAX_RESOLVED).copied().collect();
        }
        let mut checked: Vec<IpAddr> = Vec::new();
        for written in addrs.into_iter().take(MAX_RESOLVED) {
            if let Err(f) = guard::check_address(written) {
                return Err(FetchRefusal::ForbiddenAddress {
                    host: host_text,
                    address: f.address,
                    range: f.range,
                });
            }
            if guard::denied(&policy.deny_cidrs, written) {
                return Err(FetchRefusal::AddressDenied {
                    host: host_text,
                    address: written,
                });
            }
            // A mapped address is the IPv4 address as far as the connection goes: dialled,
            // bound and named to a proxy as such.
            let ip = written.to_canonical();
            if !checked.contains(&ip) {
                checked.push(ip);
            }
        }
        if checked.is_empty() {
            return Err(FetchRefusal::NoAddresses { host: host_text });
        }
        let targets = checked
            .into_iter()
            .map(|ip| Target::Address(SocketAddr::new(ip, port)))
            .collect();
        Ok((host_text, targets))
    }

    async fn hop(
        &self,
        policy: &FetchPolicy,
        session: &SessionTag,
        url: &Url,
        limit: u64,
        hops: &mut Vec<FetchHop>,
        peer: &Mutex<Option<IpAddr>>,
    ) -> Result<HopResult, FetchRefusal> {
        hops.push(FetchHop {
            url: url.to_string(),
            resolved: Vec::new(),
            connected: None,
            via: self.egress.via(),
            status: None,
            error: None,
        });
        let result = self
            .hop_inner(policy, session, url, limit, hops, peer)
            .await;
        if let (Err(e), Some(last)) = (&result, hops.last_mut()) {
            last.error = Some(e.to_string());
        }
        result
    }

    async fn hop_inner(
        &self,
        policy: &FetchPolicy,
        session: &SessionTag,
        url: &Url,
        limit: u64,
        hops: &mut [FetchHop],
        peer: &Mutex<Option<IpAddr>>,
    ) -> Result<HopResult, FetchRefusal> {
        let port = check_port(policy, url)?;
        let (host, targets) = self.resolve_checked(policy, url, port, hops).await?;
        let connect_timeout = Duration::from_millis(policy.connect_timeout_ms);
        let mut last_err = String::from("no address tried");
        let mut stream: Option<(BoxedIo, Option<SocketAddr>)> = None;
        for target in targets.iter().take(4) {
            // Defence in depth: re-check right before dialling.
            if target
                .address()
                .is_some_and(|a| guard::check_address(a.ip()).is_err())
            {
                continue;
            }
            // The policy may have changed while the name was being looked up.
            let address = target.address().map(|a| a.ip());
            still_allowed(&self.policy_for(Some(session)).1, session, url, address)?;
            *peer.lock() = address;
            match self
                .egress
                .open(
                    self.dialer.as_ref(),
                    target,
                    &policy.egress,
                    connect_timeout,
                )
                .await
            {
                Ok(io) => {
                    stream = Some((io, target.address()));
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        let (io, connected) = stream.ok_or(FetchRefusal::Connect { detail: last_err })?;
        if let Some(h) = hops.last_mut() {
            h.connected = connected;
        }
        let io: BoxedIo = if url.scheme() == "https" {
            let server_name = match url.host() {
                Some(Host::Domain(d)) => {
                    ServerName::try_from(d.to_owned()).map_err(|e| FetchRefusal::Tls {
                        detail: e.to_string(),
                    })?
                }
                Some(Host::Ipv4(a)) => ServerName::IpAddress(IpAddr::V4(a).into()),
                Some(Host::Ipv6(a)) => ServerName::IpAddress(IpAddr::V6(a).into()),
                None => {
                    return Err(FetchRefusal::BadUrl {
                        detail: "no host".into(),
                    });
                }
            };
            let config = if policy.verify_tls {
                Arc::clone(&self.tls_verify)
            } else {
                Arc::clone(&self.tls_any)
            };
            let tls = tokio_rustls::TlsConnector::from(config)
                .connect(server_name, io)
                .await
                .map_err(|e| FetchRefusal::Tls {
                    detail: e.to_string(),
                })?;
            Box::new(tls)
        } else {
            io
        };
        let http_err = |e: hyper::Error| FetchRefusal::Http {
            detail: e.to_string(),
        };
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(policy.max_header_bytes.max(8_192))
            .max_header_size(policy.max_header_bytes)
            .max_headers(128)
            .handshake::<_, Empty<Bytes>>(TokioIo::new(io))
            .await
            .map_err(http_err)?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let _guard = AbortOnDrop(driver.abort_handle());

        let path = &url[Position::BeforePath..Position::AfterQuery];
        let path = if path.is_empty() { "/" } else { path };
        let host_header = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or(&host)),
            None => url.host_str().unwrap_or(&host).to_owned(),
        };
        let mut builder = hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(path)
            .header(hyper::header::HOST, host_header)
            .header(hyper::header::USER_AGENT, policy.egress.user_agent.as_str())
            .header(hyper::header::ACCEPT, policy.egress.accept.as_str());
        if let Some(lang) = &policy.egress.accept_language {
            builder = builder.header(hyper::header::ACCEPT_LANGUAGE, lang.as_str());
        }
        let request = builder
            .header(hyper::header::ACCEPT_ENCODING, "identity")
            .header(hyper::header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(|e| FetchRefusal::Http {
                detail: e.to_string(),
            })?;
        let response = sender.send_request(request).await.map_err(http_err)?;
        let status = response.status();
        if let Some(h) = hops.last_mut() {
            h.status = Some(status.as_u16());
        }
        if status.is_redirection()
            && let Some(location) = response.headers().get(hyper::header::LOCATION)
        {
            let location = location.to_str().map_err(|_| FetchRefusal::BadUrl {
                detail: "non-ASCII Location".into(),
            })?;
            let mut next = url.join(location).map_err(|e| FetchRefusal::BadUrl {
                detail: format!("redirect: {e}"),
            })?;
            strip_url(&mut next);
            return Ok(HopResult::Redirect(next));
        }
        let reason = response
            .extensions()
            .get::<hyper::ext::ReasonPhrase>()
            .map(|r| String::from_utf8_lossy(r.as_bytes()).into_owned())
            .or_else(|| status.canonical_reason().map(str::to_owned))
            .unwrap_or_default();
        if let Some(len) = response
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            && len > limit
        {
            return Err(FetchRefusal::TooLarge { limit });
        }
        let replay_headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .filter(|(n, _)| REPLAY_HEADERS.contains(&n.as_str()))
            .map(|(n, v)| {
                (
                    n.as_str().to_owned(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let content_type = response
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
        let mut body = response.into_body();
        let mut collected = BytesMut::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(http_err)?;
            if let Ok(data) = frame.into_data() {
                if (collected.len() as u64).saturating_add(data.len() as u64) > limit {
                    return Err(FetchRefusal::TooLarge { limit });
                }
                collected.extend_from_slice(&data);
            }
        }
        let body = collected.freeze();
        Ok(HopResult::Final(FetchedObject {
            url: url.to_string(),
            final_url: url.to_string(),
            status: status.as_u16(),
            reason,
            content_type,
            replay_headers,
            sha256: sha256_hex(&body),
            body,
        }))
    }
}

/// The port of `url`, when the policy allows it.
fn check_port(policy: &FetchPolicy, url: &Url) -> Result<u16, FetchRefusal> {
    let port = url.port_or_known_default().ok_or(FetchRefusal::BadUrl {
        detail: "no port".into(),
    })?;
    if port == 0 || (!policy.ports.is_empty() && !policy.ports.iter().any(|r| r.contains(port))) {
        return Err(FetchRefusal::PortNotAllowed { port });
    }
    Ok(port)
}

/// Whether `policy` lets `session` fetch at all.
fn selected(policy: &FetchPolicy, session: &SessionTag) -> Result<(), FetchRefusal> {
    if !policy.enabled {
        return Err(FetchRefusal::Disabled);
    }
    if !policy.decoys.allows(&session.decoy_id) {
        return Err(FetchRefusal::DecoyNotAllowed {
            decoy: session.decoy_id.clone(),
        });
    }
    if !policy.sessions.allows(&session.session_id) {
        return Err(FetchRefusal::SessionNotAllowed {
            session: session.session_id.clone(),
        });
    }
    Ok(())
}

/// Whether `policy` allows a fetch of `session` that is at `url`, connected to `peer`: what
/// can be said without looking a name up.
fn still_allowed(
    policy: &FetchPolicy,
    session: &SessionTag,
    url: &Url,
    peer: Option<IpAddr>,
) -> Result<(), FetchRefusal> {
    selected(policy, session)?;
    check_scheme_and_query(policy, url)?;
    check_port(policy, url)?;
    let literal = match url.host() {
        Some(Host::Ipv4(a)) => Some(IpAddr::V4(a)),
        Some(Host::Ipv6(a)) => Some(IpAddr::V6(a)),
        Some(Host::Domain(d)) => {
            let host = d.to_ascii_lowercase();
            if let Some(p) = policy.deny_hosts.iter().find(|p| p.matches(&host)) {
                return Err(FetchRefusal::HostDenied {
                    host,
                    detail: format!("policy deny_hosts {p}"),
                });
            }
            None
        }
        None => None,
    };
    for address in literal.into_iter().chain(peer) {
        let host = url.host_str().unwrap_or_default().to_owned();
        if let Err(f) = guard::check_address(address) {
            return Err(FetchRefusal::ForbiddenAddress {
                host,
                address: f.address,
                range: f.range,
            });
        }
        if guard::denied(&policy.deny_cidrs, address) {
            return Err(FetchRefusal::AddressDenied { host, address });
        }
    }
    Ok(())
}

fn check_scheme_and_query(policy: &FetchPolicy, url: &Url) -> Result<(), FetchRefusal> {
    let scheme = url.scheme();
    let hard_ok = scheme == "http" || scheme == "https";
    if !hard_ok || !policy.schemes.iter().any(|s| s == scheme) {
        return Err(FetchRefusal::SchemeNotAllowed {
            scheme: scheme.to_owned(),
        });
    }
    if url.query().is_some() && !policy.allow_query {
        return Err(FetchRefusal::QueryNotAllowed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_credentials_and_fragment() {
        let mut u = Url::parse("http://user:pw@example.com/a#frag").unwrap();
        strip_url(&mut u);
        assert_eq!(u.as_str(), "http://example.com/a");
    }

    #[test]
    fn scheme_and_query_rules() {
        let p = FetchPolicy {
            enabled: true,
            ..FetchPolicy::default()
        };
        let ok = Url::parse("https://example.com/x").unwrap();
        assert!(check_scheme_and_query(&p, &ok).is_ok());
        let ftp = Url::parse("ftp://example.com/x").unwrap();
        assert!(matches!(
            check_scheme_and_query(&p, &ftp),
            Err(FetchRefusal::SchemeNotAllowed { .. })
        ));
        let file = Url::parse("file:///etc/passwd").unwrap();
        assert!(check_scheme_and_query(&p, &file).is_err());
        let q = Url::parse("http://example.com/x?id=decoy").unwrap();
        assert_eq!(
            check_scheme_and_query(&p, &q),
            Err(FetchRefusal::QueryNotAllowed)
        );
    }

    #[test]
    fn url_parser_normalises_odd_ipv4() {
        // WHATWG parsing turns these into IPv4 literals, which the guard then refuses.
        for s in [
            "http://0x7f.1/",
            "http://2130706433/",
            "http://127.1/",
            "http://0177.0.0.1/",
        ] {
            let u = Url::parse(s).unwrap();
            match u.host() {
                Some(Host::Ipv4(a)) => assert!(check_address(IpAddr::V4(a)).is_err(), "{s}"),
                other => panic!("{s}: {other:?}"),
            }
        }
        let mapped = Url::parse("http://[::ffff:127.0.0.1]/").unwrap();
        match mapped.host() {
            Some(Host::Ipv6(a)) => assert!(check_address(IpAddr::V6(a)).is_err()),
            other => panic!("{other:?}"),
        }
    }
}
