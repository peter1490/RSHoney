//! Shared HTTP machinery for the webhook, intake, chat and paging sinks.
//!
//! * `reqwest` with rustls and the ring provider; roots are the bundled Mozilla set plus
//!   operator-supplied PEM certificates (private SIEM CAs). No system proxy.
//! * Redirects to another origin are refused (see [`crate::destination::redirect_policy`]).
//! * Header values come from configuration, either literal or from a [`SecretRef`] resolved for
//!   each delivery (so rotation takes effect without a restart).
//! * The URL can carry a secret too (chat webhooks keep their credential in the path): with a
//!   `url_secret`, the configured URL either contains [`URL_SECRET_PLACEHOLDER`], replaced by
//!   the secret's value at each delivery, or holds only the destination's origin, and the
//!   secret's value is the whole URL, which must have the same scheme, host and port. Either
//!   way the host stays in reviewable configuration and is validated (and pinned) when the
//!   sink is built; the resolved URL is validated again under the same [`UrlPolicy`] and
//!   registered for redaction.
//! * Responses are classified into [`DeliveryError::Transient`] or
//!   [`DeliveryError::Permanent`]; `Retry-After` is honoured (delta-seconds or HTTP-date).
//! * Response bodies are never read into errors or logs; error texts are redacted.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rsh_base::Env;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};

use super::{DeliveryError, ResponseClass, SinkConfigError};
use crate::destination::{DestinationUrl, UrlPolicy, redirect_policy};
use crate::secret::{Redactor, SecretRef, SecretResolver};
use crate::timestamp::Timestamp;

/// TLS trust settings for outgoing connections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsTrust {
    /// Trust the bundled Mozilla root set.
    pub builtin_roots: bool,
    /// Additional trusted CA certificates, PEM.
    pub extra_root_pems: Vec<String>,
}

impl Default for TlsTrust {
    fn default() -> Self {
        Self {
            builtin_roots: true,
            extra_root_pems: Vec::new(),
        }
    }
}

/// Builds a rustls client configuration (ring provider, TLS 1.2 and 1.3).
pub fn rustls_client_config(
    trust: &TlsTrust,
    alpn: &[&[u8]],
) -> Result<rustls::ClientConfig, SinkConfigError> {
    client_config(trust, alpn, None)
}

/// A certificate chain and its key, to present as a client.
pub(crate) type Identity = (
    Vec<CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
);

/// [`rustls_client_config`], presenting `identity` when the server asks for a certificate.
pub(crate) fn client_config(
    trust: &TlsTrust,
    alpn: &[&[u8]],
    identity: Option<Identity>,
) -> Result<rustls::ClientConfig, SinkConfigError> {
    let mut roots = rustls::RootCertStore::empty();
    if trust.builtin_roots {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    for pem in &trust.extra_root_pems {
        let mut n = 0usize;
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let cert = cert.map_err(|e| SinkConfigError::Tls(format!("PEM: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| SinkConfigError::Tls(format!("certificate: {e}")))?;
            n = n.saturating_add(1);
        }
        if n == 0 {
            return Err(SinkConfigError::Tls("no certificate in PEM".into()));
        }
    }
    if roots.is_empty() {
        return Err(SinkConfigError::Tls("no trusted roots".into()));
    }
    // ring is the workspace's TLS provider (no C toolchain for aws-lc-rs). rustls 0.23.48
    // deprecated it because it lacks post-quantum key exchange; see the README gaps.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| SinkConfigError::Tls(e.to_string()))?
        .with_root_certificates(roots);
    let mut cfg = match identity {
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|e| SinkConfigError::Tls(format!("client certificate: {e}")))?,
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(cfg)
}

/// HTTP client settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    /// Connection timeout, milliseconds.
    pub connect_timeout_ms: u64,
    /// Whole-request timeout, milliseconds.
    pub request_timeout_ms: u64,
    /// TLS trust.
    pub tls: TlsTrust,
    /// `User-Agent`.
    pub user_agent: String,
    /// Largest request body sent, bytes; larger batches fail locally (permanent).
    pub max_body_bytes: usize,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            connect_timeout_ms: 5_000,
            request_timeout_ms: 15_000,
            tls: TlsTrust::default(),
            user_agent: "rshoney-publish".to_owned(),
            max_body_bytes: 5 * 1024 * 1024,
        }
    }
}

/// A header value: literal, or a secret with an optional prefix (`Bearer `).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HeaderSpec {
    /// From a secret.
    Secret {
        /// The secret.
        secret: SecretRef,
        /// Text before the secret value.
        #[serde(default)]
        prefix: String,
    },
    /// Literal value (must not be a credential: use `Secret`).
    Literal(String),
}

/// Header names that the sinks set themselves.
const RESERVED_HEADERS: &[&str] = &["host", "content-length", "transfer-encoding", "connection"];

/// Placeholder in a configured URL replaced by the value of the destination's `url_secret`.
pub const URL_SECRET_PLACEHOLDER: &str = "{secret}";

/// Longest URL secret value accepted, bytes.
const MAX_URL_SECRET: usize = 2048;

/// Where the URL sent to comes from.
#[derive(Clone)]
enum UrlMode {
    /// The configured URL.
    Fixed,
    /// The configured URL with the placeholder replaced by the secret.
    Template {
        prefix: String,
        suffix: String,
        secret: SecretRef,
    },
    /// The secret is the whole URL; same origin as the configured one.
    Whole { secret: SecretRef },
}

fn same_origin(a: &url::Url, b: &url::Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str().map(str::to_ascii_lowercase) == b.host_str().map(str::to_ascii_lowercase)
        && a.port_or_known_default() == b.port_or_known_default()
}

/// One configured HTTP destination: validated URL, client, headers, secrets.
pub struct HttpTarget {
    name: String,
    url: DestinationUrl,
    mode: UrlMode,
    policy: UrlPolicy,
    client: reqwest::Client,
    literal_headers: HeaderMap,
    secret_headers: Vec<(HeaderName, SecretRef, String)>,
    resolver: Arc<dyn SecretResolver>,
    redactor: parking_lot::Mutex<Redactor>,
    env: Arc<dyn Env>,
    max_body_bytes: usize,
}

impl std::fmt::Debug for HttpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpTarget")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("url_secret", &!matches!(self.mode, UrlMode::Fixed))
            .field("secret_headers", &self.secret_headers.len())
            .finish()
    }
}

/// A response that was accepted (2xx).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// HTTP status.
    pub status: u16,
}

impl HttpTarget {
    /// Validates and builds.
    pub fn new(
        name: &str,
        url: &str,
        policy: &UrlPolicy,
        http: &HttpConfig,
        headers: &BTreeMap<String, HeaderSpec>,
        resolver: Arc<dyn SecretResolver>,
        env: Arc<dyn Env>,
    ) -> Result<Self, SinkConfigError> {
        Self::new_with_url_secret(name, url, None, policy, http, headers, resolver, env)
    }

    /// Validates and builds, with the URL (or its secret part) taken from `url_secret` at each
    /// delivery (see the module documentation).
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_url_secret(
        name: &str,
        url: &str,
        url_secret: Option<&SecretRef>,
        policy: &UrlPolicy,
        http: &HttpConfig,
        headers: &BTreeMap<String, HeaderSpec>,
        resolver: Arc<dyn SecretResolver>,
        env: Arc<dyn Env>,
    ) -> Result<Self, SinkConfigError> {
        let (url, mode) = match url_secret {
            None => (DestinationUrl::parse(url, policy)?, UrlMode::Fixed),
            Some(secret) => match url.split_once(URL_SECRET_PLACEHOLDER) {
                Some((prefix, suffix)) => {
                    if suffix.contains(URL_SECRET_PLACEHOLDER) {
                        return Err(SinkConfigError::Invalid(
                            "the URL secret placeholder may appear only once".into(),
                        ));
                    }
                    // Two different stand-ins must give the same origin: the placeholder is
                    // not allowed in the scheme, the host or the port.
                    let a = DestinationUrl::parse(&format!("{prefix}a{suffix}"), policy)?;
                    let b = DestinationUrl::parse(&format!("{prefix}b{suffix}"), policy)?;
                    if !same_origin(a.as_url(), b.as_url()) {
                        return Err(SinkConfigError::Invalid(
                            "the URL secret placeholder must come after the host".into(),
                        ));
                    }
                    (
                        a,
                        UrlMode::Template {
                            prefix: prefix.to_owned(),
                            suffix: suffix.to_owned(),
                            secret: secret.clone(),
                        },
                    )
                }
                None => (
                    DestinationUrl::parse(url, policy)?,
                    UrlMode::Whole {
                        secret: secret.clone(),
                    },
                ),
            },
        };
        let mut literal_headers = HeaderMap::new();
        let mut secret_headers = Vec::new();
        for (k, v) in headers {
            let hn = HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| SinkConfigError::Header(crate::escape::visible(k, 80)))?;
            if RESERVED_HEADERS.contains(&hn.as_str()) {
                return Err(SinkConfigError::Header(format!("{hn} is set by the sink")));
            }
            match v {
                HeaderSpec::Literal(s) => {
                    let hv = HeaderValue::from_str(s)
                        .map_err(|_| SinkConfigError::Header(hn.to_string()))?;
                    literal_headers.insert(hn, hv);
                }
                HeaderSpec::Secret { secret, prefix } => {
                    if HeaderValue::from_str(prefix).is_err() {
                        return Err(SinkConfigError::Header(hn.to_string()));
                    }
                    secret_headers.push((hn, secret.clone(), prefix.clone()));
                }
            }
        }
        let tls = rustls_client_config(&http.tls, &[b"http/1.1"])?;
        let https_only = policy.allowed_schemes.iter().all(|s| s == "https");
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .redirect(redirect_policy(
                url.as_url(),
                policy.follow_same_host_redirects,
            ))
            .connect_timeout(Duration::from_millis(http.connect_timeout_ms))
            .timeout(Duration::from_millis(http.request_timeout_ms))
            .user_agent(http.user_agent.clone())
            .no_proxy()
            .https_only(https_only)
            .build()
            .map_err(|e| SinkConfigError::Tls(e.to_string()))?;
        Ok(Self {
            name: name.to_owned(),
            url,
            mode,
            policy: policy.clone(),
            client,
            literal_headers,
            secret_headers,
            resolver,
            redactor: parking_lot::Mutex::new(Redactor::new()),
            env,
            max_body_bytes: http.max_body_bytes,
        })
    }

    /// Destination name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The destination URL as configured (for a URL secret, its origin; the secret part is
    /// never stored here).
    pub fn url(&self) -> &DestinationUrl {
        &self.url
    }

    /// Whether the URL (or part of it) comes from a secret.
    pub fn has_url_secret(&self) -> bool {
        !matches!(self.mode, UrlMode::Fixed)
    }

    /// The URL to send to now: the configured one, or the one built from the URL secret,
    /// validated under the destination's policy and checked against the configured origin.
    pub async fn resolve_url(&self) -> Result<url::Url, DeliveryError> {
        let (secret, candidate) = match &self.mode {
            UrlMode::Fixed => return Ok(self.url.as_url().clone()),
            UrlMode::Template {
                prefix,
                suffix,
                secret,
            } => {
                let s = self.secret(secret).await?;
                (s.clone(), format!("{prefix}{}{suffix}", s.expose()))
            }
            UrlMode::Whole { secret } => {
                let s = self.secret(secret).await?;
                (s.clone(), s.expose().to_owned())
            }
        };
        let refuse = |why: &str| DeliveryError::permanent(ResponseClass::Local, why.to_owned());
        if secret.is_empty() || secret.expose().len() > MAX_URL_SECRET {
            return Err(refuse("URL secret is empty or too long"));
        }
        if secret
            .expose()
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(refuse("URL secret contains spaces or control characters"));
        }
        let resolved = DestinationUrl::parse(&candidate, &self.policy)
            .map_err(|e| refuse(&self.redact(&format!("URL from secret refused: {e}"))))?;
        if !same_origin(resolved.as_url(), self.url.as_url()) {
            return Err(refuse(
                "URL from secret does not match the configured scheme, host and port",
            ));
        }
        Ok(resolved.as_url().clone())
    }

    /// The environment.
    pub fn env(&self) -> &Arc<dyn Env> {
        &self.env
    }

    /// Resolves a secret and registers it for redaction.
    pub async fn secret(
        &self,
        r: &SecretRef,
    ) -> Result<crate::secret::SecretString, DeliveryError> {
        match self.resolver.resolve(r).await {
            Ok(s) => {
                self.redactor.lock().add(&s);
                Ok(s)
            }
            Err(e) => Err(DeliveryError::permanent(
                ResponseClass::Local,
                format!("secret unavailable: {e}"),
            )),
        }
    }

    /// Redacts known secrets from `s`.
    pub fn redact(&self, s: &str) -> String {
        self.redactor.lock().redact(s)
    }

    /// POSTs `body`. `extra` headers override configured ones.
    pub async fn post(
        &self,
        body: Vec<u8>,
        content_type: &str,
        extra: Vec<(HeaderName, HeaderValue)>,
    ) -> Result<Accepted, DeliveryError> {
        if body.len() > self.max_body_bytes {
            return Err(DeliveryError::permanent(
                ResponseClass::Local,
                format!("body of {} bytes exceeds max_body_bytes", body.len()),
            ));
        }
        let mut headers = self.literal_headers.clone();
        for (name, sref, prefix) in &self.secret_headers {
            let s = self.secret(sref).await?;
            let v = HeaderValue::from_str(&format!("{prefix}{}", s.expose())).map_err(|_| {
                DeliveryError::permanent(ResponseClass::Local, "secret is not a valid header value")
            })?;
            let mut v = v;
            v.set_sensitive(true);
            headers.insert(name.clone(), v);
        }
        if let Ok(ct) = HeaderValue::from_str(content_type) {
            headers.insert(reqwest::header::CONTENT_TYPE, ct);
        }
        for (k, v) in extra {
            headers.insert(k, v);
        }
        let url = self.resolve_url().await?;
        let result = self
            .client
            .post(url)
            .headers(headers)
            .body(body)
            .send()
            .await;
        match result {
            Ok(resp) => {
                classify(&resp, Timestamp::now(self.env.as_ref())).map_err(|e| self.redact_error(e))
            }
            Err(e) => Err(self.redact_error(classify_transport(&e))),
        }
    }

    fn redact_error(&self, e: DeliveryError) -> DeliveryError {
        let red = self.redactor.lock();
        match e {
            DeliveryError::Transient {
                class,
                status,
                retry_after,
                detail,
            } => DeliveryError::Transient {
                class,
                status,
                retry_after,
                detail: red.redact(&detail),
            },
            DeliveryError::Permanent {
                class,
                status,
                detail,
            } => DeliveryError::Permanent {
                class,
                status,
                detail: red.redact(&detail),
            },
        }
    }
}

/// Parses `Retry-After`: delta-seconds or an HTTP-date relative to `now`.
pub fn parse_retry_after(value: &str, now: Timestamp) -> Option<Duration> {
    let v = value.trim();
    if v.is_empty() || v.len() > 64 {
        return None;
    }
    if v.bytes().all(|b| b.is_ascii_digit()) {
        return v.parse::<u64>().ok().map(Duration::from_secs);
    }
    let at = Timestamp::parse_http_date(v).ok()?;
    Some(at.duration_since(now).unwrap_or(Duration::ZERO))
}

/// Classifies an HTTP response.
pub fn classify_status(
    status: u16,
    retry_after: Option<Duration>,
    location_host: Option<String>,
) -> Result<Accepted, DeliveryError> {
    match status {
        200..=299 => Ok(Accepted { status }),
        300..=399 => Err(DeliveryError::Permanent {
            class: ResponseClass::Redirect,
            status: Some(status),
            detail: format!(
                "redirect refused (to {})",
                location_host.unwrap_or_else(|| "unknown host".into())
            ),
        }),
        429 => Err(DeliveryError::Transient {
            class: ResponseClass::RateLimited,
            status: Some(status),
            retry_after,
            detail: "rate limited".into(),
        }),
        408 | 425 | 500..=599 => Err(DeliveryError::Transient {
            class: ResponseClass::ServerError,
            status: Some(status),
            retry_after,
            detail: format!("server answered {status}"),
        }),
        _ => Err(DeliveryError::Permanent {
            class: ResponseClass::ClientError,
            status: Some(status),
            detail: format!("destination answered {status}"),
        }),
    }
}

pub(crate) fn classify(
    resp: &reqwest::Response,
    now: Timestamp,
) -> Result<Accepted, DeliveryError> {
    let status = resp.status().as_u16();
    let retry_after = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_retry_after(v, now));
    let location_host = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|l| resp.url().join(l).ok())
        .and_then(|u| u.host_str().map(|h| crate::escape::visible(h, 253)));
    classify_status(status, retry_after, location_host)
}

pub(crate) fn classify_transport(e: &reqwest::Error) -> DeliveryError {
    // reqwest error texts can include the URL; only the class and a fixed text are kept.
    if e.is_timeout() {
        DeliveryError::transient(ResponseClass::Timeout, "request timed out")
    } else if e.is_connect() {
        DeliveryError::transient(ResponseClass::Connect, "could not connect")
    } else if e.is_redirect() {
        DeliveryError::permanent(ResponseClass::Redirect, "redirect refused")
    } else if e.is_builder() {
        DeliveryError::permanent(ResponseClass::Local, "request could not be built")
    } else {
        DeliveryError::transient(ResponseClass::Protocol, "exchange failed")
    }
}

/// `name: value` header pair from strings known to be valid.
pub fn header(name: &str, value: &str) -> Option<(HeaderName, HeaderValue)> {
    Some((
        HeaderName::from_bytes(name.as_bytes()).ok()?,
        HeaderValue::from_str(value).ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_forms() {
        let now = Timestamp::parse_rfc3339("1994-11-06T08:49:30Z").unwrap();
        assert_eq!(
            parse_retry_after("120", now),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", now),
            Some(Duration::from_secs(7))
        );
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:00 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("soon", now), None);
        assert_eq!(parse_retry_after("-1", now), None);
    }

    #[test]
    fn status_classes() {
        assert!(classify_status(204, None, None).is_ok());
        assert_eq!(
            classify_status(302, None, Some("evil.example".into()))
                .unwrap_err()
                .class(),
            ResponseClass::Redirect
        );
        assert!(!classify_status(400, None, None).unwrap_err().is_retryable());
        assert!(!classify_status(401, None, None).unwrap_err().is_retryable());
        assert!(classify_status(408, None, None).unwrap_err().is_retryable());
        let e = classify_status(429, Some(Duration::from_secs(3)), None).unwrap_err();
        assert_eq!(e.class(), ResponseClass::RateLimited);
        assert_eq!(e.retry_after(), Some(Duration::from_secs(3)));
        assert!(classify_status(503, None, None).unwrap_err().is_retryable());
    }

    #[test]
    fn tls_config_builds() {
        assert!(rustls_client_config(&TlsTrust::default(), &[]).is_ok());
        let none = TlsTrust {
            builtin_roots: false,
            extra_root_pems: vec![],
        };
        assert!(rustls_client_config(&none, &[]).is_err());
        let bad = TlsTrust {
            builtin_roots: false,
            extra_root_pems: vec!["not a pem".into()],
        };
        assert!(rustls_client_config(&bad, &[]).is_err());
    }
}
