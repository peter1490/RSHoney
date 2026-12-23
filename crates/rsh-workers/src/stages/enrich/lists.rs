//! Refresh of the enrichment lists from the URLs the operator configured.
//!
//! [`HttpsListFetcher`] is rsh-enrich's [`ListFetcher`] over an HTTPS client: it fetches only
//! the `refresh.location` of the lists in the stage configuration (any other location is
//! refused, so nothing derived from event data can reach it), follows no redirect, uses no
//! proxy from the environment, sends the validators of the last accepted fetch, and stops
//! reading at the list's `max_bytes` (and the fetcher's own cap) and at its deadline. Error
//! messages never contain the URL (it may carry a token).
//!
//! The stage starts rsh-enrich's list refresher and provider retry tasks once, from lane 0,
//! after that lane restored its checkpoint: the checkpoint of lane 0 carries the refresh state
//! of every list (validators, schedule, failure count), so a restart neither fetches every
//! list again at once nor forgets its validators.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use rsh_base::BoxFuture;
use rsh_enrich::{EnrichConfig, FetchError, FetchRequest, FetchResponse, ListFetcher};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};

/// `stages.enrich.list_fetch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ListFetchConfig {
    /// Refresh the lists that have a `refresh` section (needs a Tokio runtime; off in
    /// `--check`).
    pub enabled: bool,
    /// Deadline of one fetch, body included, milliseconds.
    pub timeout_ms: u64,
    /// Deadline of the connection, milliseconds.
    pub connect_timeout_ms: u64,
    /// Largest body read, bytes, whatever a list's `max_bytes` says.
    pub max_bytes: u64,
    /// Extra CA certificates (PEM) trusted besides the web PKI roots.
    pub ca_file: Option<PathBuf>,
    /// Allow `http://` locations (development only).
    pub allow_http: bool,
    /// `User-Agent` sent to list providers; empty: none is sent. The default names neither
    /// this product nor what it is used for: a list provider learns only that something
    /// fetches its list.
    pub user_agent: String,
    /// Also run rsh-enrich's provider retry task (requests skipped for rate limits or quota,
    /// retried later), when a provider is configured.
    pub provider_retry: bool,
}

impl Default for ListFetchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_ms: 60_000,
            connect_timeout_ms: 10_000,
            max_bytes: 64 * 1024 * 1024,
            ca_file: None,
            allow_http: false,
            user_agent: "http-client".to_owned(),
            provider_retry: true,
        }
    }
}

/// Largest CA file read, bytes.
const MAX_CA_FILE: u64 = 1 << 20;
/// Longest validator kept from a response.
const MAX_VALIDATOR: usize = 256;

/// The [`ListFetcher`] of the stage: HTTPS, configured locations only.
pub struct HttpsListFetcher {
    client: reqwest::Client,
    allowed: BTreeSet<String>,
    timeout: Duration,
    max_bytes: u64,
}

impl std::fmt::Debug for HttpsListFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsListFetcher")
            .field("locations", &self.allowed.len())
            .field("timeout", &self.timeout)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

/// The refresh locations of `enrich`'s lists.
pub fn configured_locations(enrich: &EnrichConfig) -> Vec<String> {
    enrich
        .lists
        .iter()
        .filter_map(|l| l.refresh.as_ref().map(|r| r.location.clone()))
        .collect()
}

fn check_location(location: &str, allow_http: bool) -> Result<url::Url, String> {
    let u = url::Url::parse(location.trim()).map_err(|_| "not a URL".to_owned())?;
    match u.scheme() {
        "https" => {}
        "http" if allow_http => {}
        other => return Err(format!("scheme {other} is not allowed (https only)")),
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err("no host".to_owned());
    }
    Ok(u)
}

/// A validator from a response header: visible ASCII, bounded.
fn validator(h: Option<&reqwest::header::HeaderValue>) -> Option<String> {
    let s = h?.to_str().ok()?;
    (s.len() <= MAX_VALIDATOR && s.bytes().all(|b| (0x20..0x7f).contains(&b))).then(|| s.to_owned())
}

fn transport(e: &reqwest::Error) -> FetchError {
    let mut s = e.to_string();
    if let Some(u) = e.url() {
        s = s.replace(u.as_str(), "<url>");
    }
    FetchError::Failed(s)
}

impl HttpsListFetcher {
    /// A fetcher allowed to fetch `locations` only. Every location must be an `https` URL
    /// (or `http` with `allow_http`).
    pub fn new(
        cfg: &ListFetchConfig,
        locations: impl IntoIterator<Item = String>,
    ) -> Result<Self, String> {
        let mut allowed = BTreeSet::new();
        for (i, l) in locations.into_iter().enumerate() {
            check_location(&l, cfg.allow_http).map_err(|e| format!("refresh location {i}: {e}"))?;
            allowed.insert(l);
        }
        if cfg.timeout_ms == 0 || cfg.connect_timeout_ms == 0 || cfg.max_bytes == 0 {
            return Err("list_fetch: timeouts and max_bytes must be positive".to_owned());
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(p) = &cfg.ca_file {
            let shown = p.display();
            let meta = std::fs::metadata(p).map_err(|e| format!("ca_file {shown}: {e}"))?;
            if meta.len() > MAX_CA_FILE {
                return Err(format!("ca_file {shown}: larger than {MAX_CA_FILE} bytes"));
            }
            let pem = std::fs::read(p).map_err(|e| format!("ca_file {shown}: {e}"))?;
            for cert in CertificateDer::pem_slice_iter(&pem) {
                let cert = cert.map_err(|e| format!("ca_file {shown}: {e}"))?;
                roots
                    .add(cert)
                    .map_err(|e| format!("ca_file {shown}: {e}"))?;
            }
        }
        // ring, as rsh-store: pure Rust apart from ring's assembly, no C toolchain.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .referer(false)
            .connect_timeout(Duration::from_millis(cfg.connect_timeout_ms))
            .pool_max_idle_per_host(1)
            .pool_idle_timeout(Duration::from_secs(30));
        if !cfg.user_agent.is_empty() {
            client = client.user_agent(cfg.user_agent.clone());
        }
        let client = client.build().map_err(|e| format!("HTTP client: {e}"))?;
        Ok(Self {
            client,
            allowed,
            timeout: Duration::from_millis(cfg.timeout_ms),
            max_bytes: cfg.max_bytes,
        })
    }

    /// A fetcher for the refresh locations of `enrich`'s lists.
    pub fn for_lists(cfg: &ListFetchConfig, enrich: &EnrichConfig) -> Result<Self, String> {
        Self::new(cfg, configured_locations(enrich))
    }

    /// Locations it may fetch.
    pub fn locations(&self) -> usize {
        self.allowed.len()
    }

    async fn get(&self, req: &FetchRequest) -> Result<FetchResponse, FetchError> {
        if !self.allowed.contains(&req.location) {
            return Err(FetchError::Failed(
                "location is not a configured list location".to_owned(),
            ));
        }
        let url = url::Url::parse(req.location.trim())
            .map_err(|_| FetchError::Failed("not a URL".to_owned()))?;
        let mut rb = self.client.get(url);
        if let Some(e) = req.etag.as_deref()
            && let Ok(v) = reqwest::header::HeaderValue::from_str(e)
        {
            rb = rb.header(reqwest::header::IF_NONE_MATCH, v);
        }
        if let Some(m) = req.last_modified.as_deref()
            && let Ok(v) = reqwest::header::HeaderValue::from_str(m)
        {
            rb = rb.header(reqwest::header::IF_MODIFIED_SINCE, v);
        }
        let resp = rb.send().await.map_err(|e| transport(&e))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(FetchResponse::NotModified);
        }
        if !status.is_success() {
            return Err(FetchError::Failed(format!(
                "HTTP status {}",
                status.as_u16()
            )));
        }
        let max = req.max_bytes.min(self.max_bytes);
        if resp.content_length().is_some_and(|n| n > max) {
            return Err(FetchError::TooLarge(max));
        }
        let etag = validator(resp.headers().get(reqwest::header::ETAG));
        let last_modified = validator(resp.headers().get(reqwest::header::LAST_MODIFIED));
        let cap = usize::try_from(max).unwrap_or(usize::MAX);
        let mut body: Vec<u8> = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| transport(&e))?;
            if chunk.len() > cap.saturating_sub(body.len()) {
                return Err(FetchError::TooLarge(max));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(FetchResponse::Content {
            body,
            etag,
            last_modified,
        })
    }
}

impl ListFetcher for HttpsListFetcher {
    fn fetch<'a>(
        &'a self,
        request: &'a FetchRequest,
    ) -> BoxFuture<'a, Result<FetchResponse, FetchError>> {
        Box::pin(async move {
            match tokio::time::timeout(self.timeout, self.get(request)).await {
                Ok(r) => r,
                Err(_) => Err(FetchError::Failed("timed out".to_owned())),
            }
        })
    }
}

#[cfg(test)]
mod tests;
