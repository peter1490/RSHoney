//! Fetch proxy: the single, policy-controlled path by which a twin's download may be
//! retrieved from the real internet.
//!
//! Order of checks for every fetch: master switch → session and decoy selectors → URL
//! (scheme, credentials stripped, query) → rate and per-session quota → then, for **every
//! hop** including redirects: host name rules → port → resolution → [`guard::check_address`]
//! and `deny_cidrs` on **every** resolved address (one forbidden address refuses the hop) →
//! connection to exactly a checked address through the [`Dialer`]. Requests carry only the
//! egress identity's headers: no cookie, credential, referrer or forwarded header of the twin
//! ever leaves.

pub mod guard;
pub mod policy;

use std::collections::HashMap;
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
use url::{Host, Position, Url};

use crate::config::ConfigError;
use crate::events::{Answer, EventContext, FakeNetEvent, FetchHop, FetchRecord, SessionTag};
use crate::sinks::{Artifact, ArtifactKind, ArtifactSink, FakeNetObserver};
use crate::util::sha256_hex;

pub use guard::{ForbiddenAddress, ForbiddenRange, check_address};
pub use policy::{EgressIdentity, FetchPolicy, Selector};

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

#[derive(Debug)]
struct Quota {
    tokens: f64,
    last: Option<Duration>,
    sessions: HashMap<String, Usage>,
}

/// The fetch proxy.
pub struct FetchProxy {
    policy: RwLock<Arc<FetchPolicy>>,
    resolver: Arc<dyn Resolver>,
    dialer: Arc<dyn Dialer>,
    artifacts: Arc<dyn ArtifactSink>,
    observer: Arc<dyn FakeNetObserver>,
    env: Arc<dyn Env>,
    tls_verify: Arc<ClientConfig>,
    tls_any: Arc<ClientConfig>,
    quota: Mutex<Quota>,
}

impl fmt::Debug for FetchProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchProxy")
            .field("policy", &self.policy.read())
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
    /// Builds a proxy with `policy` (validated). Fetches go through `resolver` and `dialer`;
    /// results are stored in `artifacts` and reported to `observer`.
    pub fn new(
        policy: FetchPolicy,
        resolver: Arc<dyn Resolver>,
        dialer: Arc<dyn Dialer>,
        artifacts: Arc<dyn ArtifactSink>,
        observer: Arc<dyn FakeNetObserver>,
        env: Arc<dyn Env>,
    ) -> Result<Self, FetchSetupError> {
        policy.validate()?;
        let burst = f64::from(policy.burst.max(1));
        Ok(Self {
            policy: RwLock::new(Arc::new(policy)),
            resolver,
            dialer,
            artifacts,
            observer,
            env,
            tls_verify: client_config(true)?,
            tls_any: client_config(false)?,
            quota: Mutex::new(Quota {
                tokens: burst,
                last: None,
                sessions: HashMap::new(),
            }),
        })
    }

    /// The current policy.
    pub fn policy(&self) -> Arc<FetchPolicy> {
        Arc::clone(&self.policy.read())
    }

    /// Replaces the policy (takes effect for fetches that start afterwards).
    pub fn set_policy(&self, policy: FetchPolicy) -> Result<(), ConfigError> {
        policy.validate()?;
        *self.policy.write() = Arc::new(policy);
        Ok(())
    }

    /// Whether the master switch is on.
    pub fn is_enabled(&self) -> bool {
        self.policy.read().enabled
    }

    /// Forgets the quota usage of a finished session.
    pub fn forget_session(&self, session_id: &str) {
        self.quota.lock().sessions.remove(session_id);
    }

    /// Fetches `req.url` if policy allows, stores the body, and reports a [`FetchRecord`].
    pub async fn fetch(&self, req: FetchRequest, ctx: &EventContext) -> FetchOutcome {
        let policy = self.policy();
        let started = self.env.monotonic();
        let mut hops: Vec<FetchHop> = Vec::new();
        let result = self.run(&policy, &req, &mut hops).await;
        let elapsed_ms = u64::try_from(self.env.monotonic().saturating_sub(started).as_millis())
            .unwrap_or(u64::MAX);
        let (answer, content_type) = match &result {
            Ok(obj) => (
                Answer::Fetched {
                    url: obj.url.clone(),
                    final_url: obj.final_url.clone(),
                    status: obj.status,
                    sha256: obj.sha256.clone(),
                    size: obj.body.len() as u64,
                },
                obj.content_type.clone(),
            ),
            Err(refusal) => (
                Answer::Refused {
                    reason: refusal.to_string(),
                },
                None,
            ),
        };
        let mut ctx = ctx.clone();
        ctx.time_unix_ms = crate::util::unix_millis(self.env.as_ref());
        self.observer.on_event(FakeNetEvent::Fetch(FetchRecord {
            ctx,
            requested_url: req.url.clone(),
            hops,
            answer,
            content_type,
            elapsed_ms,
        }));
        match result {
            Ok(obj) => FetchOutcome::Fetched(obj),
            Err(r) => FetchOutcome::Refused(r),
        }
    }

    async fn run(
        &self,
        policy: &FetchPolicy,
        req: &FetchRequest,
        hops: &mut Vec<FetchHop>,
    ) -> Result<FetchedObject, FetchRefusal> {
        if !policy.enabled {
            return Err(FetchRefusal::Disabled);
        }
        let session = req.session.as_ref().ok_or(FetchRefusal::UnknownSession)?;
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
        let mut url = Url::parse(&req.url).map_err(|e| FetchRefusal::BadUrl {
            detail: e.to_string(),
        })?;
        strip_url(&mut url);
        check_scheme_and_query(policy, &url)?;
        let byte_budget = self.reserve(policy, &session.session_id)?;
        let limit = policy.max_bytes.min(byte_budget);
        let timeout = Duration::from_millis(policy.timeout_ms);
        let original = url.to_string();
        let result = tokio::time::timeout(timeout, async {
            let mut current = url;
            let mut redirects: u8 = 0;
            loop {
                match self.hop(policy, &current, limit, hops).await? {
                    HopResult::Final(mut obj) => {
                        obj.url = original.clone();
                        return Ok(obj);
                    }
                    HopResult::Redirect(next) => {
                        if redirects >= policy.max_redirects {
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
        let obj = result?;
        {
            let mut q = self.quota.lock();
            if let Some(u) = q.sessions.get_mut(&session.session_id) {
                u.bytes = u.bytes.saturating_add(obj.body.len() as u64);
            }
        }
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
        if let Err(e) = self.artifacts.store(artifact).await {
            tracing::warn!(error = %e, "fetched payload could not be stored");
        }
        Ok(obj)
    }

    /// Takes a rate token and a session fetch; returns the session's remaining byte budget.
    fn reserve(&self, policy: &FetchPolicy, session_id: &str) -> Result<u64, FetchRefusal> {
        let now = self.env.monotonic();
        let mut q = self.quota.lock();
        let capacity = f64::from(policy.burst.max(1));
        let rate_per_sec = f64::from(policy.rate_per_minute) / 60.0;
        if let Some(last) = q.last {
            let dt = now.saturating_sub(last).as_secs_f64();
            q.tokens = (q.tokens + dt * rate_per_sec).min(capacity);
        }
        q.last = Some(now);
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
        if q.tokens < 1.0 {
            return Err(FetchRefusal::RateLimited);
        }
        q.tokens -= 1.0;
        let usage = q.sessions.entry(session_id.to_owned()).or_default();
        usage.fetches = usage.fetches.saturating_add(1);
        Ok(policy.max_bytes_per_session.saturating_sub(usage.bytes))
    }

    async fn resolve_checked(
        &self,
        policy: &FetchPolicy,
        url: &Url,
        hops: &mut [FetchHop],
    ) -> Result<(String, Vec<IpAddr>), FetchRefusal> {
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
        for ip in addrs.into_iter().take(MAX_RESOLVED) {
            if let Err(f) = guard::check_address(ip) {
                return Err(FetchRefusal::ForbiddenAddress {
                    host: host_text,
                    address: f.address,
                    range: f.range,
                });
            }
            if policy.deny_cidrs.iter().any(|c| c.contains(ip)) {
                return Err(FetchRefusal::AddressDenied {
                    host: host_text,
                    address: ip,
                });
            }
            if !checked.contains(&ip) {
                checked.push(ip);
            }
        }
        if checked.is_empty() {
            return Err(FetchRefusal::NoAddresses { host: host_text });
        }
        Ok((host_text, checked))
    }

    async fn hop(
        &self,
        policy: &FetchPolicy,
        url: &Url,
        limit: u64,
        hops: &mut Vec<FetchHop>,
    ) -> Result<HopResult, FetchRefusal> {
        hops.push(FetchHop {
            url: url.to_string(),
            resolved: Vec::new(),
            connected: None,
            status: None,
            error: None,
        });
        let result = self.hop_inner(policy, url, limit, hops).await;
        if let (Err(e), Some(last)) = (&result, hops.last_mut()) {
            last.error = Some(e.to_string());
        }
        result
    }

    async fn hop_inner(
        &self,
        policy: &FetchPolicy,
        url: &Url,
        limit: u64,
        hops: &mut [FetchHop],
    ) -> Result<HopResult, FetchRefusal> {
        let port = url.port_or_known_default().ok_or(FetchRefusal::BadUrl {
            detail: "no port".into(),
        })?;
        if port == 0 || (!policy.ports.is_empty() && !policy.ports.iter().any(|r| r.contains(port)))
        {
            return Err(FetchRefusal::PortNotAllowed { port });
        }
        let (host, addrs) = self.resolve_checked(policy, url, hops).await?;
        let connect_timeout = Duration::from_millis(policy.connect_timeout_ms);
        let mut last_err = String::from("no address tried");
        let mut stream: Option<(BoxedIo, SocketAddr)> = None;
        for ip in addrs.iter().take(4) {
            // Defence in depth: re-check right before dialling.
            if guard::check_address(*ip).is_err() {
                continue;
            }
            let target = SocketAddr::new(*ip, port);
            let bind = match ip {
                IpAddr::V4(_) => policy.egress.bind_v4.map(IpAddr::V4),
                IpAddr::V6(_) => policy.egress.bind_v6.map(IpAddr::V6),
            };
            match self.dialer.dial(target, bind, connect_timeout).await {
                Ok(io) => {
                    stream = Some((io, target));
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        let (io, connected) = stream.ok_or(FetchRefusal::Connect { detail: last_err })?;
        if let Some(h) = hops.last_mut() {
            h.connected = Some(connected);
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
