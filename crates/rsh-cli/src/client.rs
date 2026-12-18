//! The one HTTP client of the CLI.
//!
//! - HTTPS through rustls (ring provider) with the platform verifier, plus optional extra roots.
//!   `http://` is refused before anything is sent, except to a loopback address.
//! - No redirects (a 3xx is an error), explicit timeouts, capped response sizes.
//! - No proxy unless one is configured ([`ProxyConfig`]); the usual `HTTPS_PROXY` variables are
//!   ignored, and a loopback API is never reached through a proxy.
//! - The bearer key is sent as a sensitive header value and appears in no error.
//! - Problem documents become [`ClientError::Api`] with the API's code.
//! - Reads (`GET`) are retried at most `read_retries` times on 429, 502, 503, 504 and connection
//!   failures, honouring `Retry-After` up to `max_retry_wait`. Changes are sent exactly once: no
//!   retry here, reqwest's own protocol-level retries are disabled, and changes go over a fresh
//!   connection each time, so an idle connection closed by the server cannot cause a replay.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Url;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use crate::contract::{Operation, ParamIn};
use crate::credentials::{ApiKey, ProxyCredentials};
use crate::output::sanitize::{sanitize, sanitize_clip};
use crate::problem::Problem;

/// Largest error body read to find a problem document.
const MAX_ERROR_BODY: usize = 256 * 1024;

/// Client settings.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// Base URL of the API (`https://rsh.example`; a path prefix is kept).
    pub base_url: String,
    /// Whole-request timeout of buffered calls; idle-read timeout of downloads and streams.
    pub timeout: Duration,
    /// Connection timeout.
    pub connect_timeout: Duration,
    /// Largest buffered response body.
    pub max_body_bytes: usize,
    /// Largest download.
    pub max_download_bytes: u64,
    /// Retries of a read.
    pub read_retries: u32,
    /// Longest `Retry-After` honoured (longer: no retry).
    pub max_retry_wait: Duration,
    /// PEM file of extra trusted roots.
    pub ca_file: Option<std::path::PathBuf>,
    /// HTTP(S) proxy (`None`: direct connections).
    pub proxy: Option<ProxyConfig>,
}

/// An HTTP(S) proxy for the API requests.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    /// `http://host:port` or `https://host:port` (checked by [`check_proxy_url`]).
    pub url: Url,
    /// Hosts reached directly (`NO_PROXY` syntax: names, `.domain`, addresses, CIDR blocks).
    pub no_proxy: Vec<String>,
    /// Credentials sent to the proxy.
    pub credentials: Option<ProxyCredentials>,
}

/// Checks a proxy URL: `http` or `https`, a host, no credentials (they come from
/// `RSH_PROXY_CREDENTIALS[_FILE]`), no path, query or fragment.
pub fn check_proxy_url(raw: &str) -> Result<Url, String> {
    let shown = sanitize_clip(raw, 200);
    let u = Url::parse(raw.trim()).map_err(|e| format!("invalid proxy URL `{shown}`: {e}"))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(
            "the proxy URL must not carry credentials; set RSH_PROXY_CREDENTIALS_FILE".to_owned(),
        );
    }
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!(
            "unsupported proxy scheme `{}`; use http:// or https://",
            sanitize_clip(u.scheme(), 20)
        ));
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err(format!("the proxy URL `{shown}` has no host"));
    }
    if u.query().is_some() || u.fragment().is_some() || !matches!(u.path(), "" | "/") {
        return Err("a proxy URL is a scheme, a host and a port only".to_owned());
    }
    Ok(u)
}

/// Checks a `NO_PROXY` list (comma-separated): at most 256 entries of host-name characters.
pub fn parse_no_proxy(raw: &str) -> Result<Vec<String>, String> {
    let list: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let ok = |h: &String| {
        h.len() <= 255
            && h.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'.' | b'-' | b'_' | b':' | b'/' | b'*' | b'[' | b']')
            })
    };
    if list.len() > 256 || !list.iter().all(ok) {
        return Err(
            "RSH_NO_PROXY: at most 256 comma-separated host names, domains, addresses or CIDR              blocks"
                .to_owned(),
        );
    }
    Ok(list)
}

/// Whether a base URL designates this host (`localhost` or a loopback address).
fn is_loopback(u: &Url) -> bool {
    match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            base_url: String::new(),
            timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            max_body_bytes: 32 * 1024 * 1024,
            max_download_bytes: 4 * 1024 * 1024 * 1024,
            read_retries: 2,
            max_retry_wait: Duration::from_secs(60),
            ca_file: None,
            proxy: None,
        }
    }
}

/// Why a call failed. Messages are sanitised and never contain the key.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Invalid input or configuration; nothing was sent.
    #[error("{0}")]
    Usage(String),
    /// The API answered with a problem document (or a 4xx without one).
    #[error("refused by the API: {}", .0.code)]
    Api(Box<Problem>),
    /// The server answered 5xx without a problem document.
    #[error("the server answered HTTP {0} without a problem document")]
    Server(u16),
    /// The API answered with a redirect, which is never followed.
    #[error("refusing to follow a redirect (HTTP {status}{location})")]
    Redirect {
        /// Status.
        status: u16,
        /// `, to <location>` when known (sanitised).
        location: String,
    },
    /// No answer in time.
    #[error("no answer within the timeout")]
    Timeout,
    /// Connection or TLS failure.
    #[error("cannot reach the API: {0}")]
    Connect(String),
    /// The response is larger than allowed.
    #[error("the response is larger than the {0}-byte limit")]
    TooLarge(u64),
    /// The response cannot be used.
    #[error("malformed response: {0}")]
    Malformed(String),
    /// Another transport failure.
    #[error("transport failure: {0}")]
    Transport(String),
}

impl ClientError {
    fn from_reqwest(e: reqwest::Error) -> Self {
        let e = e.without_url();
        if e.is_timeout() {
            return ClientError::Timeout;
        }
        let mut msg = e.to_string();
        let mut src = std::error::Error::source(&e);
        let mut n = 0;
        while let Some(s) = src {
            msg.push_str(": ");
            msg.push_str(&s.to_string());
            src = s.source();
            n += 1;
            if n > 6 {
                break;
            }
        }
        let msg = sanitize_clip(&msg, 400);
        if e.is_connect() {
            ClientError::Connect(msg)
        } else {
            ClientError::Transport(msg)
        }
    }
}

/// A request for one operation.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    /// The operation.
    pub op: &'a Operation,
    /// Path parameters.
    pub path: Vec<(String, String)>,
    /// Query parameters.
    pub query: Vec<(String, String)>,
    /// `If-Match`.
    pub if_match: Option<String>,
    /// Other declared header parameters.
    pub headers: Vec<(String, String)>,
    /// JSON body.
    pub body: Option<Vec<u8>>,
}

impl<'a> Request<'a> {
    /// A request for `op` with no parameters.
    pub fn new(op: &'a Operation) -> Self {
        Self {
            op,
            path: Vec::new(),
            query: Vec::new(),
            if_match: None,
            headers: Vec::new(),
            body: None,
        }
    }

    /// Adds a path parameter.
    pub fn path(mut self, k: &str, v: &str) -> Self {
        self.path.push((k.to_owned(), v.to_owned()));
        self
    }

    /// Adds a query parameter.
    pub fn query(mut self, k: &str, v: &str) -> Self {
        self.query.push((k.to_owned(), v.to_owned()));
        self
    }

    /// Sets `If-Match`.
    pub fn if_match(mut self, etag: Option<&str>) -> Self {
        self.if_match = etag.map(str::to_owned);
        self
    }

    /// Sets a JSON body.
    pub fn json(mut self, v: &serde_json::Value) -> Self {
        self.body = serde_json::to_vec(v).ok();
        self
    }
}

/// A buffered response.
#[derive(Clone, Debug)]
pub struct Response {
    /// Status.
    pub status: u16,
    /// Headers.
    pub headers: HeaderMap,
    /// Body.
    pub body: Vec<u8>,
}

fn header_text(h: &HeaderMap, name: &str) -> Option<String> {
    let v = h.get(name)?.to_str().ok()?;
    if v.len() > 1024 || !v.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return None;
    }
    Some(v.to_owned())
}

impl Response {
    /// The `ETag` header (visible ASCII only).
    pub fn etag(&self) -> Option<String> {
        header_text(&self.headers, "etag")
    }

    /// The media type without parameters, lower-case.
    pub fn media_type(&self) -> Option<String> {
        media_type(&self.headers)
    }

    /// A header as text, when it is short visible ASCII.
    pub fn header(&self, name: &str) -> Option<String> {
        header_text(&self.headers, name)
    }

    /// The body as JSON.
    pub fn json(&self) -> Result<serde_json::Value, ClientError> {
        serde_json::from_slice(&self.body)
            .map_err(|e| ClientError::Malformed(sanitize_clip(&e.to_string(), 200)))
    }
}

fn media_type(h: &HeaderMap) -> Option<String> {
    let v = h.get("content-type")?.to_str().ok()?;
    Some(
        v.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
    )
}

/// Checks a base URL: `https://` anywhere, `http://` only to a loopback address; no
/// credentials, query or fragment.
pub fn check_base_url(raw: &str) -> Result<Url, String> {
    let shown = sanitize_clip(raw, 200);
    let u = Url::parse(raw.trim()).map_err(|e| format!("invalid API URL `{shown}`: {e}"))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err("the API URL must not carry credentials".to_owned());
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err("the API URL must not have a query or a fragment".to_owned());
    }
    let host = u
        .host()
        .ok_or_else(|| format!("the API URL `{shown}` has no host"))?;
    match u.scheme() {
        "https" => Ok(u),
        "http" => {
            let loopback = match host {
                url::Host::Ipv4(ip) => ip.is_loopback(),
                url::Host::Ipv6(ip) => ip.is_loopback(),
                url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
            };
            if loopback {
                Ok(u)
            } else {
                Err(format!(
                    "refusing http:// to `{shown}`: plain HTTP is allowed only to a loopback \
                     address; use https://"
                ))
            }
        }
        other => Err(format!(
            "unsupported URL scheme `{}`; use https://",
            sanitize_clip(other, 20)
        )),
    }
}

/// Percent-encodes one path segment (everything but RFC 3986 unreserved characters).
pub fn encode_segment(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The client.
pub struct Client {
    base: Url,
    key: ApiKey,
    reads: reqwest::Client,
    changes: reqwest::Client,
    cfg: ClientConfig,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.base.as_str())
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

fn tls_config(ca_file: Option<&Path>) -> Result<rustls::ClientConfig, String> {
    // The ring provider without the post-quantum hybrid group is the project convention.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let config = match ca_file {
        None => {
            use rustls_platform_verifier::BuilderVerifierExt;
            builder
                .with_platform_verifier()
                .map_err(|e| e.to_string())?
        }
        Some(path) => {
            use rustls::pki_types::CertificateDer;
            use rustls::pki_types::pem::PemObject;
            let shown = sanitize(&path.display().to_string());
            let roots: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
                .map_err(|e| format!("cannot read the CA file {shown}: {e}"))?
                .collect::<Result<_, _>>()
                .map_err(|e| format!("invalid PEM in the CA file {shown}: {e}"))?;
            if roots.is_empty() {
                return Err(format!("the CA file {shown} holds no certificate"));
            }
            let verifier =
                rustls_platform_verifier::Verifier::new_with_extra_roots(roots, provider)
                    .map_err(|e| e.to_string())?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
        }
    };
    Ok(config.with_no_client_auth())
}

impl Client {
    /// Builds a client. Fails (nothing sent) on a refused URL or a bad TLS setup.
    pub fn new(cfg: ClientConfig, key: ApiKey) -> Result<Self, ClientError> {
        let base = check_base_url(&cfg.base_url).map_err(ClientError::Usage)?;
        let builder = || -> Result<reqwest::ClientBuilder, ClientError> {
            let mut b = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .referer(false)
                .connect_timeout(cfg.connect_timeout)
                .read_timeout(cfg.timeout)
                .user_agent(concat!("rsh/", env!("CARGO_PKG_VERSION")));
            // Always the ring configuration: reqwest would otherwise look for a process-wide
            // provider (and panic without one), even for a loopback http:// URL.
            let tls = tls_config(cfg.ca_file.as_deref()).map_err(ClientError::Usage)?;
            b = b.tls_backend_preconfigured(tls);
            if base.scheme() == "https" {
                b = b.https_only(true);
            }
            b = match cfg.proxy.as_ref().filter(|_| !is_loopback(&base)) {
                Some(p) => {
                    let mut proxy = reqwest::Proxy::all(p.url.as_str()).map_err(|e| {
                        ClientError::Usage(format!(
                            "invalid proxy: {}",
                            sanitize_clip(&e.without_url().to_string(), 200)
                        ))
                    })?;
                    if !p.no_proxy.is_empty() {
                        proxy =
                            proxy.no_proxy(reqwest::NoProxy::from_string(&p.no_proxy.join(",")));
                    }
                    if let Some(c) = &p.credentials {
                        let (user, password) = c.parts();
                        proxy = proxy.basic_auth(user, password);
                    }
                    // An explicit proxy also turns the environment's proxy variables off.
                    b.proxy(proxy)
                }
                None => b.no_proxy(),
            };
            if base
                .host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case("localhost"))
            {
                // Pin `localhost` to the loopback addresses: never resolved elsewhere.
                let port = base.port_or_known_default().unwrap_or(80);
                b = b
                    .resolve(
                        "localhost",
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                    )
                    .resolve(
                        "localhost",
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
                    );
            }
            Ok(b)
        };
        let reads = builder()?.build().map_err(ClientError::from_reqwest)?;
        let changes = builder()?
            .pool_max_idle_per_host(0)
            .build()
            .map_err(ClientError::from_reqwest)?;
        Ok(Self {
            base,
            key,
            reads,
            changes,
            cfg,
        })
    }

    /// The settings.
    pub fn config(&self) -> &ClientConfig {
        &self.cfg
    }

    /// The URL of a request.
    pub fn url_for(&self, req: &Request<'_>) -> Result<Url, ClientError> {
        let mut path = String::new();
        let tpl = req.op.path.as_str();
        let mut rest = tpl;
        while let Some(open) = rest.find('{') {
            path.push_str(rest.get(..open).unwrap_or(""));
            let after = rest.get(open + 1..).unwrap_or("");
            let Some(close) = after.find('}') else {
                return Err(ClientError::Usage("malformed path template".to_owned()));
            };
            let name = after.get(..close).unwrap_or("");
            let value = req
                .path
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
                .ok_or_else(|| {
                    ClientError::Usage(format!("missing path parameter `{}`", sanitize(name)))
                })?;
            if value.is_empty() || value == "." || value == ".." {
                return Err(ClientError::Usage(format!(
                    "path parameter `{}` must not be empty, `.` or `..`",
                    sanitize(name)
                )));
            }
            path.push_str(&encode_segment(value));
            rest = after.get(close + 1..).unwrap_or("");
        }
        path.push_str(rest);
        let prefix = self.base.path().trim_end_matches('/');
        let mut url = self.base.clone();
        url.set_path(&format!("{prefix}{path}"));
        if !req.query.is_empty() {
            let mut q = url.query_pairs_mut();
            for (k, v) in &req.query {
                q.append_pair(k, v);
            }
        }
        Ok(url)
    }

    fn headers(&self, req: &Request<'_>) -> Result<HeaderMap, ClientError> {
        let mut h = HeaderMap::new();
        let mut auth = HeaderValue::from_str(&format!("Bearer {}", self.key.expose()))
            .map_err(|_| ClientError::Usage("the API key cannot be sent in a header".to_owned()))?;
        auth.set_sensitive(true);
        h.insert(reqwest::header::AUTHORIZATION, auth);
        let mut accept: Vec<&str> = req.op.success_types();
        accept.push("application/problem+json");
        if let Ok(v) = HeaderValue::from_str(&accept.join(", ")) {
            h.insert(reqwest::header::ACCEPT, v);
        }
        if req.body.is_some() {
            h.insert(
                reqwest::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
        let visible = |name: &str, v: &str| -> Result<HeaderValue, ClientError> {
            if v.is_empty()
                || v.len() > 1024
                || !v.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            {
                return Err(ClientError::Usage(format!(
                    "header `{}` must be 1-1024 visible ASCII characters",
                    sanitize(name)
                )));
            }
            HeaderValue::from_str(v)
                .map_err(|_| ClientError::Usage(format!("invalid header `{}`", sanitize(name))))
        };
        if let Some(tag) = &req.if_match {
            h.insert(reqwest::header::IF_MATCH, visible("If-Match", tag)?);
        }
        for (k, v) in &req.headers {
            if req.op.param(ParamIn::Header, k).is_none() || k.eq_ignore_ascii_case("if-match") {
                return Err(ClientError::Usage(format!(
                    "header `{}` is not a parameter of {}",
                    sanitize(k),
                    req.op.id
                )));
            }
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| {
                ClientError::Usage(format!("invalid header name `{}`", sanitize(k)))
            })?;
            h.insert(name, visible(k, v)?);
        }
        Ok(h)
    }

    /// Sends a request and reads the whole body (capped). Error statuses become errors.
    pub async fn send(&self, req: &Request<'_>) -> Result<Response, ClientError> {
        let resp = self.exchange(req, true).await?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = read_capped(resp, self.cfg.max_body_bytes).await?;
        Ok(Response {
            status,
            headers,
            body,
        })
    }

    /// Sends a request and returns the successful response unread, for streaming (downloads,
    /// exports, event streams). Only the idle-read timeout applies.
    pub async fn open(&self, req: &Request<'_>) -> Result<reqwest::Response, ClientError> {
        self.exchange(req, false).await
    }

    async fn exchange(
        &self,
        req: &Request<'_>,
        buffered: bool,
    ) -> Result<reqwest::Response, ClientError> {
        let url = self.url_for(req)?;
        let headers = self.headers(req)?;
        let method = reqwest::Method::from_bytes(req.op.method.as_bytes())
            .map_err(|_| ClientError::Usage("unsupported method".to_owned()))?;
        let read = req.op.is_read();
        let http = if read { &self.reads } else { &self.changes };
        let mut attempt: u32 = 0;
        loop {
            let mut rb = http
                .request(method.clone(), url.clone())
                .headers(headers.clone());
            if buffered {
                rb = rb.timeout(self.cfg.timeout);
            }
            if let Some(b) = &req.body {
                rb = rb.body(b.clone());
            }
            tracing::debug!(op = %req.op.id, method = %req.op.method, attempt, "request");
            let outcome = rb.send().await;
            let retry_wait = match outcome {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    tracing::debug!(op = %req.op.id, status, "response");
                    if (200..300).contains(&status) {
                        return Ok(resp);
                    }
                    if (300..400).contains(&status) {
                        let location = resp
                            .headers()
                            .get("location")
                            .and_then(|v| v.to_str().ok())
                            .map(|l| format!(", to {}", sanitize_clip(l, 200)))
                            .unwrap_or_default();
                        return Err(ClientError::Redirect { status, location });
                    }
                    let retry_after = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.trim().parse::<u64>().ok());
                    let ct = resp
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let body = read_capped(resp, MAX_ERROR_BODY).await.unwrap_or_default();
                    let problem = Problem::parse(status, ct.as_deref(), &body);
                    let retryable = matches!(status, 429 | 502 | 503 | 504);
                    let err = match problem {
                        Some(p) => ClientError::Api(Box::new(p)),
                        None if status >= 500 => ClientError::Server(status),
                        None => ClientError::Api(Box::new(Problem::bare(status))),
                    };
                    if !(read && retryable && attempt < self.cfg.read_retries) {
                        return Err(err);
                    }
                    let hinted = retry_after.or(match &err {
                        ClientError::Api(p) => p.retry_after_seconds,
                        _ => None,
                    });
                    let wait = hinted
                        .map(Duration::from_secs)
                        .unwrap_or_else(|| Duration::from_secs(1u64 << attempt.min(4)));
                    if wait > self.cfg.max_retry_wait {
                        return Err(err);
                    }
                    wait
                }
                Err(e) => {
                    let err = ClientError::from_reqwest(e);
                    let retryable = matches!(err, ClientError::Connect(_));
                    if !(read && retryable && attempt < self.cfg.read_retries) {
                        return Err(err);
                    }
                    Duration::from_millis(500u64 << attempt.min(4))
                }
            };
            attempt += 1;
            tracing::debug!(op = %req.op.id, wait_ms = retry_wait.as_millis() as u64, "retrying a read");
            tokio::time::sleep(retry_wait).await;
        }
    }
}

/// Reads a whole body, refusing more than `cap` bytes.
pub async fn read_capped(mut resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, ClientError> {
    let cap64 = cap as u64;
    if resp.content_length().is_some_and(|l| l > cap64) {
        return Err(ClientError::TooLarge(cap64));
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(ClientError::from_reqwest)? {
        if buf.len().saturating_add(chunk.len()) > cap {
            return Err(ClientError::TooLarge(cap64));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// The media type of a streaming response.
pub fn response_media_type(resp: &reqwest::Response) -> Option<String> {
    media_type(resp.headers())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_policy() {
        assert!(check_base_url("https://rsh.example").is_ok());
        assert!(check_base_url("https://rsh.example/prefix/").is_ok());
        assert!(check_base_url("http://127.0.0.1:8081").is_ok());
        assert!(check_base_url("http://[::1]:8081").is_ok());
        assert!(check_base_url("http://localhost:8081").is_ok());
        assert!(check_base_url("http://192.0.2.10").is_err());
        assert!(check_base_url("http://rsh.example").is_err());
        assert!(check_base_url("http://127.0.0.1.rsh.example").is_err());
        assert!(check_base_url("https://user:pw@rsh.example").is_err());
        assert!(check_base_url("https://rsh.example/?a=1").is_err());
        assert!(check_base_url("ftp://rsh.example").is_err());
        assert!(check_base_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn encodes_segments() {
        assert_eq!(encode_segment("dcy_01"), "dcy_01");
        assert_eq!(encode_segment("a/b?c#d e"), "a%2Fb%3Fc%23d%20e");
        assert_eq!(encode_segment("é"), "%C3%A9");
    }
}
