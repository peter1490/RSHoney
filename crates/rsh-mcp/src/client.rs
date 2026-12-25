//! The API client. It can issue exactly the requests of [`AssistRequest`], all `GET`: the four
//! `assist` operations under `api/v1/assist/` and six other read operations, each checked
//! against its exact path. There is no generic request method. Redirects are not followed, bodies
//! are capped, timeouts are bounded, and problem documents become [`ToolError`]s that carry
//! the API's code and nothing from this host.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER, USER_AGENT};
use reqwest::{StatusCode, Url};
use rsh_base::Env;
use serde::de::DeserializeOwned;

use crate::config::Settings;
use crate::error::{LocalCode, ToolError};
use crate::limiter::{Gate, Refusal};
use crate::sanitize::TextPolicy;
use crate::secret::{ApiKey, ProxyCredentials};
use crate::time_range::Window;
use crate::wire::{
    ActorReport, AddressReport, ExploitReport, Problem, SessionPage, WireClusterOp, WireCustody,
    WireHunt, WireLab, WireMissPage, WireShareDestinations,
};

/// Parameters of `assistSearchSessions` (all validated by the tool layer).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchParams {
    /// Filter expression.
    pub q: Option<String>,
    /// Sort expression.
    pub sort: Option<String>,
    /// Cursor of a previous page.
    pub cursor: Option<String>,
    /// Page size.
    pub limit: u32,
    /// Time range.
    pub window: Option<Window>,
}

/// The subject of a hunt query (exactly one, as `buildHuntQuery` requires).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HuntSubject {
    /// A session (`SessionId`).
    Session(String),
    /// An artifact (`Sha256Digest`).
    Artifact(String),
    /// A directory-match row identifier.
    DirectoryMatch(String),
}

/// Parameters of `listMisses` (all validated by the tool layer).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MissParams {
    /// Filter expression.
    pub q: Option<String>,
    /// Sort expression.
    pub sort: Option<String>,
    /// Cursor of a previous page.
    pub cursor: Option<String>,
    /// Page size.
    pub limit: u32,
    /// Window start (canonical timestamp).
    pub from: Option<String>,
    /// Window end (canonical timestamp).
    pub to: Option<String>,
}

/// Parameters of `buildHuntQuery` (validated by the tool layer, checked again here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HuntParams {
    /// What to hunt for.
    pub subject: HuntSubject,
    /// Window start (canonical timestamp), or the API's default.
    pub from: Option<String>,
    /// Window end (canonical timestamp), or now.
    pub to: Option<String>,
}

/// One of the read operations this server calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssistRequest {
    /// `GET /api/v1/assist/sessions`.
    SearchSessions(SearchParams),
    /// `GET /api/v1/assist/addresses/{ip}`.
    LookupAddress(IpAddr, Window),
    /// `GET /api/v1/assist/exploits/{vuln}` (`vuln` checked by [`crate::ids::is_vuln_id`]).
    ExploitActivity(String, Window),
    /// `GET /api/v1/assist/actors/{id}` (`id` checked by [`crate::ids::is_actor_id`]).
    GetActor(String, Window),
    /// `GET /api/v1/assist/exploits/{vuln}?product=…` (`product` checked by
    /// [`crate::ids::is_product`]).
    ExploitActivityForProduct(String, Window, String),
    /// `GET /api/v1/sessions/{id}/custody`.
    SessionCustody(String),
    /// `GET /api/v1/sessions/{id}/lab`.
    SessionLabEvidence(String),
    /// `GET /api/v1/hunt-queries`.
    HuntQuery(HuntParams),
    /// `GET /api/v1/share-destinations`.
    ShareDestinations,
    /// `GET /api/v1/cluster-operations/{id}` (`id` checked by
    /// [`crate::ids::is_actor_operation_id`]).
    ClusterOperation(String),
    /// `GET /api/v1/misses`.
    Misses(MissParams),
}

impl AssistRequest {
    /// The contract's operation identifier.
    pub fn operation_id(&self) -> &'static str {
        match self {
            AssistRequest::SearchSessions(_) => "assistSearchSessions",
            AssistRequest::LookupAddress(..) => "assistLookupAddress",
            AssistRequest::ExploitActivity(..) | AssistRequest::ExploitActivityForProduct(..) => {
                "assistExploitActivity"
            }
            AssistRequest::GetActor(..) => "assistGetActor",
            AssistRequest::SessionCustody(_) => "getSessionCustody",
            AssistRequest::SessionLabEvidence(_) => "getSessionLabEvidence",
            AssistRequest::HuntQuery(_) => "buildHuntQuery",
            AssistRequest::ShareDestinations => "listShareDestinations",
            AssistRequest::ClusterOperation(_) => "getClusterOperation",
            AssistRequest::Misses(_) => "listMisses",
        }
    }

    /// The exact path (relative to the base) of the operations outside `assist`, once their
    /// identifiers are checked; `None` for the `assist` operations (checked by prefix).
    fn exact_path(&self) -> Result<Option<String>, ToolError> {
        let invalid = || ToolError::local(LocalCode::InvalidArgument);
        Ok(Some(match self {
            AssistRequest::SessionCustody(id) if crate::ids::is_session_id(id) => {
                format!("api/v1/sessions/{id}/custody")
            }
            AssistRequest::SessionLabEvidence(id) if crate::ids::is_session_id(id) => {
                format!("api/v1/sessions/{id}/lab")
            }
            AssistRequest::HuntQuery(_) => "api/v1/hunt-queries".to_owned(),
            AssistRequest::ShareDestinations => "api/v1/share-destinations".to_owned(),
            AssistRequest::Misses(_) => "api/v1/misses".to_owned(),
            AssistRequest::ClusterOperation(id) if crate::ids::is_actor_operation_id(id) => {
                format!("api/v1/cluster-operations/{id}")
            }
            AssistRequest::SessionCustody(_)
            | AssistRequest::SessionLabEvidence(_)
            | AssistRequest::ClusterOperation(_) => return Err(invalid()),
            _ => return Ok(None),
        }))
    }

    /// The request URL under `base`.
    pub fn url(&self, base: &Url) -> Result<Url, ToolError> {
        let invalid = || ToolError::local(LocalCode::InvalidArgument);
        let mut url = base.clone();
        let mut query: Vec<(&str, String)> = Vec::new();
        let window = |q: &mut Vec<(&str, String)>, w: &Window| {
            q.push(("from", w.from.clone()));
            if let Some(t) = &w.to {
                q.push(("to", t.clone()));
            }
        };
        let exact = self.exact_path()?;
        {
            let mut segs = url.path_segments_mut().map_err(|()| invalid())?;
            segs.pop_if_empty().extend(["api", "v1"]);
            match self {
                AssistRequest::SearchSessions(p) => {
                    segs.extend(["assist", "sessions"]);
                    if let Some(q) = &p.q {
                        query.push(("q", q.clone()));
                    }
                    if let Some(s) = &p.sort {
                        query.push(("sort", s.clone()));
                    }
                    if let Some(c) = &p.cursor {
                        query.push(("cursor", c.clone()));
                    }
                    query.push(("limit", p.limit.to_string()));
                    if let Some(w) = &p.window {
                        window(&mut query, w);
                    }
                }
                AssistRequest::LookupAddress(ip, w) => {
                    segs.extend(["assist", "addresses", &ip.to_string()]);
                    window(&mut query, w);
                }
                AssistRequest::ExploitActivity(v, w) => {
                    if !crate::ids::is_vuln_id(v) {
                        return Err(invalid());
                    }
                    segs.extend(["assist", "exploits", v.as_str()]);
                    window(&mut query, w);
                }
                AssistRequest::ExploitActivityForProduct(v, w, product) => {
                    if !crate::ids::is_vuln_id(v) || !crate::ids::is_product(product) {
                        return Err(invalid());
                    }
                    segs.extend(["assist", "exploits", v.as_str()]);
                    window(&mut query, w);
                    query.push(("product", product.clone()));
                }
                AssistRequest::GetActor(a, w) => {
                    if !crate::ids::is_actor_id(a) {
                        return Err(invalid());
                    }
                    segs.extend(["assist", "actors", a.as_str()]);
                    window(&mut query, w);
                }
                AssistRequest::SessionCustody(id) => {
                    segs.extend(["sessions", id.as_str(), "custody"]);
                }
                AssistRequest::SessionLabEvidence(id) => {
                    segs.extend(["sessions", id.as_str(), "lab"]);
                }
                AssistRequest::HuntQuery(h) => {
                    segs.push("hunt-queries");
                    let (name, id, ok) = match &h.subject {
                        HuntSubject::Session(id) => ("session", id, crate::ids::is_session_id(id)),
                        HuntSubject::Artifact(id) => ("artifact", id, crate::ids::is_sha256(id)),
                        HuntSubject::DirectoryMatch(id) => {
                            ("directory_match", id, crate::ids::is_directory_match_id(id))
                        }
                    };
                    if !ok {
                        return Err(invalid());
                    }
                    query.push((name, id.clone()));
                    for (k, t) in [("from", &h.from), ("to", &h.to)] {
                        if let Some(t) = t {
                            if crate::ids::canonical_timestamp(t).is_none() {
                                return Err(invalid());
                            }
                            query.push((k, t.clone()));
                        }
                    }
                }
                AssistRequest::ShareDestinations => {
                    segs.push("share-destinations");
                }
                AssistRequest::ClusterOperation(id) => {
                    segs.extend(["cluster-operations", id.as_str()]);
                }
                AssistRequest::Misses(p) => {
                    segs.push("misses");
                    if let Some(q) = &p.q {
                        query.push(("q", q.clone()));
                    }
                    if let Some(s) = &p.sort {
                        query.push(("sort", s.clone()));
                    }
                    if let Some(c) = &p.cursor {
                        query.push(("cursor", c.clone()));
                    }
                    query.push(("limit", p.limit.to_string()));
                    for (k, t) in [("from", &p.from), ("to", &p.to)] {
                        if let Some(t) = t {
                            if crate::ids::canonical_timestamp(t).is_none() {
                                return Err(invalid());
                            }
                            query.push((k, t.clone()));
                        }
                    }
                }
            }
        }
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        // Defence in depth: whatever the inputs, the request stays under the assist prefix, or
        // on the exact path of its operation.
        let in_place = match &exact {
            Some(rel) => url.path() == format!("{}{rel}", base.path()),
            None => url
                .path()
                .starts_with(&format!("{}api/v1/assist/", base.path())),
        };
        if !in_place || url.path().contains("/../") || url.origin() != base.origin() {
            return Err(invalid());
        }
        Ok(url)
    }
}

/// HTTP client for the read operations of [`AssistRequest`].
pub struct ApiClient {
    http: reqwest::Client,
    base: Url,
    key: ApiKey,
    max_body: usize,
    gate: Gate,
    text: TextPolicy,
}

impl std::fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiClient")
            .field("key", &self.key)
            .field("max_body", &self.max_body)
            .finish_non_exhaustive()
    }
}

/// Why the client could not be built.
#[derive(Debug, thiserror::Error)]
#[error("cannot build the HTTP client: {0}")]
pub struct BuildError(String);

impl ApiClient {
    /// Builds the client: rustls with the ring provider and the platform verifier, no
    /// redirects, bounded timeouts, and the configured proxy (none otherwise; environment
    /// proxy variables are ignored). Proxy credentials, when configured, are read from the
    /// process environment or their file.
    pub fn new(settings: &Settings, key: ApiKey, env: Arc<dyn Env>) -> Result<Self, BuildError> {
        let creds = match (&settings.proxy, &settings.config.api.proxy_credentials) {
            (Some(_), Some(source)) => Some(
                ProxyCredentials::load(source, &crate::config::ProcessEnv)
                    .map_err(|e| BuildError(format!("proxy credentials: {e}")))?,
            ),
            _ => None,
        };
        Self::with_proxy_credentials(settings, key, creds, env)
    }

    /// As [`ApiClient::new`], with the proxy credentials given (`None`: an unauthenticated
    /// proxy, or no proxy).
    pub fn with_proxy_credentials(
        settings: &Settings,
        key: ApiKey,
        proxy_credentials: Option<ProxyCredentials>,
        env: Arc<dyn Env>,
    ) -> Result<Self, BuildError> {
        use rustls_platform_verifier::BuilderVerifierExt;
        let api = &settings.config.api;
        // The ring provider without the post-quantum hybrid group is the project convention
        // (as in rsh-api's key-set fetcher).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| BuildError(e.to_string()))?
            .with_platform_verifier()
            .map_err(|e| BuildError(e.to_string()))?
            .with_no_client_auth();
        let mut builder = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .timeout(Duration::from_secs(api.timeout_secs))
            .connect_timeout(Duration::from_secs(api.connect_timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(api.max_concurrent_requests);
        builder = match &settings.proxy {
            Some(url) => {
                let mut proxy = reqwest::Proxy::all(url.as_str())
                    .map_err(|e| BuildError(format!("proxy: {}", e.without_url())))?;
                if !api.no_proxy.is_empty() {
                    proxy = proxy.no_proxy(reqwest::NoProxy::from_string(&api.no_proxy.join(",")));
                }
                if let Some(c) = &proxy_credentials {
                    let (user, password) = c.parts();
                    proxy = proxy.basic_auth(user, password);
                }
                // An explicit proxy also turns off the environment's proxy variables.
                builder.proxy(proxy)
            }
            None => builder.no_proxy(),
        };
        let http = builder.build().map_err(|e| BuildError(e.to_string()))?;
        if key.header_value().is_none() {
            return Err(BuildError("the API key cannot be sent as a header".into()));
        }
        Ok(Self {
            http,
            base: settings.api_base.clone(),
            key,
            max_body: api.max_response_bytes,
            gate: Gate::new(
                env,
                api.max_concurrent_requests,
                api.requests_per_minute,
                api.burst,
            ),
            text: settings.config.limits.text_policy(),
        })
    }

    /// The key, for scrubbing output.
    pub(crate) fn key(&self) -> &ApiKey {
        &self.key
    }

    /// `assistSearchSessions`.
    pub async fn search_sessions(&self, p: SearchParams) -> Result<SessionPage, ToolError> {
        self.get(&AssistRequest::SearchSessions(p)).await
    }

    /// `assistLookupAddress`.
    pub async fn lookup_address(&self, ip: IpAddr, w: Window) -> Result<AddressReport, ToolError> {
        self.get(&AssistRequest::LookupAddress(ip, w)).await
    }

    /// `assistExploitActivity`.
    pub async fn exploit_activity(
        &self,
        vuln: String,
        w: Window,
    ) -> Result<ExploitReport, ToolError> {
        self.get(&AssistRequest::ExploitActivity(vuln, w)).await
    }

    /// `assistGetActor`.
    pub async fn get_actor(&self, actor: String, w: Window) -> Result<ActorReport, ToolError> {
        self.get(&AssistRequest::GetActor(actor, w)).await
    }

    /// `assistExploitActivity` restricted to one product.
    pub async fn exploit_activity_for_product(
        &self,
        vuln: String,
        w: Window,
        product: String,
    ) -> Result<ExploitReport, ToolError> {
        self.get(&AssistRequest::ExploitActivityForProduct(vuln, w, product))
            .await
    }

    /// `getSessionCustody`.
    pub async fn session_custody(&self, session: String) -> Result<WireCustody, ToolError> {
        self.get(&AssistRequest::SessionCustody(session)).await
    }

    /// `getSessionLabEvidence` (an audited read).
    pub async fn session_lab_evidence(&self, session: String) -> Result<WireLab, ToolError> {
        self.get(&AssistRequest::SessionLabEvidence(session)).await
    }

    /// `buildHuntQuery`.
    pub async fn hunt_query(&self, p: HuntParams) -> Result<WireHunt, ToolError> {
        self.get(&AssistRequest::HuntQuery(p)).await
    }

    /// `listShareDestinations`.
    pub async fn share_destinations(&self) -> Result<WireShareDestinations, ToolError> {
        self.get(&AssistRequest::ShareDestinations).await
    }

    /// `listMisses`.
    pub async fn misses(&self, p: MissParams) -> Result<WireMissPage, ToolError> {
        self.get(&AssistRequest::Misses(p)).await
    }

    /// `getClusterOperation`.
    pub async fn cluster_operation(&self, id: String) -> Result<WireClusterOp, ToolError> {
        self.get(&AssistRequest::ClusterOperation(id)).await
    }

    async fn get<T: DeserializeOwned>(&self, req: &AssistRequest) -> Result<T, ToolError> {
        let url = req.url(&self.base)?;
        let _permit = self.gate.try_enter().map_err(|r| match r {
            Refusal::Busy => ToolError::local(LocalCode::LocalBusy),
            Refusal::Rate(s) => {
                let mut e = ToolError::local(LocalCode::LocalRateLimited);
                e.retry_after_seconds = Some(s);
                e
            }
        })?;
        let auth = self
            .key
            .header_value()
            .ok_or_else(|| ToolError::local(LocalCode::ApiUnreachable))?;
        let op = req.operation_id();
        let started = std::time::Instant::now();
        let resp = self
            .http
            .get(url)
            .header(AUTHORIZATION, auth)
            .header(ACCEPT, "application/json, application/problem+json")
            .header(USER_AGENT, concat!("rsh-mcp/", env!("CARGO_PKG_VERSION")))
            .send()
            .await
            .map_err(|e| transport_error(op, e))?;
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let json = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| {
                let v = v.trim().to_ascii_lowercase();
                v.starts_with("application/json") || v.starts_with("application/problem+json")
            })
            .unwrap_or(false);
        let mut body = read_capped(resp, self.max_body, op).await?;
        scrub_secret(&mut body, self.key.expose());
        tracing::debug!(
            operation = op,
            status = status.as_u16(),
            bytes = body.len(),
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "api answer"
        );
        if status == StatusCode::OK {
            if !json {
                return Err(ToolError::local(LocalCode::InvalidApiResponse));
            }
            return serde_json::from_slice::<T>(&body).map_err(|e| {
                tracing::warn!(
                    operation = op,
                    line = e.line(),
                    column = e.column(),
                    "response does not match the contract"
                );
                ToolError::local(LocalCode::InvalidApiResponse)
            });
        }
        if status.is_client_error() || status.is_server_error() {
            let problem: Problem = if json {
                serde_json::from_slice(&body).unwrap_or_default()
            } else {
                Problem::default()
            };
            let code = problem.code.as_deref().unwrap_or("");
            let mut e = ToolError::api(
                status.as_u16(),
                code,
                problem.retry_after_seconds.or(retry_after),
                problem.request_id.as_deref(),
            );
            if status == StatusCode::BAD_REQUEST {
                e = e.with_field_errors(
                    problem
                        .errors
                        .iter()
                        .map(|f| (f.field.as_str(), f.message.as_str())),
                    &self.text,
                );
            }
            return Err(e);
        }
        // 1xx, other 2xx, 3xx (redirects are never followed).
        let mut e = ToolError::local(LocalCode::UnexpectedStatus);
        e.status = Some(status.as_u16());
        Err(e)
    }
}

/// Maps a transport failure to a fixed code; the library's text (without the URL, which can
/// hold the caller's filter) goes to the log only.
fn transport_error(op: &str, e: reqwest::Error) -> ToolError {
    let code = if e.is_timeout() {
        LocalCode::ApiTimeout
    } else {
        LocalCode::ApiUnreachable
    };
    let e = e.without_url();
    let mut chain = e.to_string();
    let mut cur = std::error::Error::source(&e);
    for _ in 0..4 {
        let Some(err) = cur else { break };
        chain.push_str(": ");
        chain.push_str(&err.to_string());
        cur = err.source();
    }
    tracing::warn!(operation = op, code = code.as_str(), error = %chain, "api request failed");
    ToolError::local(code)
}

/// Overwrites every occurrence of `secret` in a UTF-8 body with `*` before anything parses it,
/// so that no rendering (truncated ones included) can show even part of the key. Linear time
/// (`str::find` is a two-way search).
fn scrub_secret(body: &mut Vec<u8>, secret: &str) {
    if secret.is_empty() {
        return;
    }
    if let Ok(text) = std::str::from_utf8(body)
        && text.contains(secret)
    {
        *body = text.replace(secret, &"*".repeat(secret.len())).into_bytes();
    }
}

/// Reads the body, refusing anything beyond `max` bytes (declared or streamed).
async fn read_capped(
    mut resp: reqwest::Response,
    max: usize,
    op: &str,
) -> Result<Vec<u8>, ToolError> {
    if resp
        .content_length()
        .is_some_and(|l| l > u64::try_from(max).unwrap_or(u64::MAX))
    {
        tracing::warn!(operation = op, "response body larger than the cap");
        return Err(ToolError::local(LocalCode::ResponseTooLarge));
    }
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > max {
                    tracing::warn!(operation = op, "response body larger than the cap");
                    return Err(ToolError::local(LocalCode::ResponseTooLarge));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(buf),
            Err(e) => return Err(transport_error(op, e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://api.example/prefix/").unwrap_or_else(|_| unreachable!())
    }

    fn w() -> Window {
        Window {
            from: "2026-01-01T00:00:00Z".into(),
            to: None,
        }
    }

    #[test]
    fn urls() {
        let u = AssistRequest::LookupAddress(
            "2001:db8::1".parse().unwrap_or(IpAddr::from([0u8; 4])),
            w(),
        )
        .url(&base())
        .map(|u| u.to_string());
        assert_eq!(
            u.ok().as_deref(),
            Some(
                "https://api.example/prefix/api/v1/assist/addresses/2001:db8::1?from=2026-01-01T00%3A00%3A00Z"
            )
        );
        let u = AssistRequest::SearchSessions(SearchParams {
            q: Some("protocol:ssh AND \"a b\"&x=1".into()),
            limit: 5,
            ..SearchParams::default()
        })
        .url(&base())
        .map(|u| u.to_string());
        assert_eq!(
            u.ok().as_deref(),
            Some(
                "https://api.example/prefix/api/v1/assist/sessions?q=protocol%3Assh+AND+%22a+b%22%26x%3D1&limit=5"
            )
        );
        assert!(
            AssistRequest::ExploitActivity("..".into(), w())
                .url(&base())
                .is_err()
        );
        assert!(
            AssistRequest::ExploitActivity("a/../../admin".into(), w())
                .url(&base())
                .is_err()
        );
        assert!(
            AssistRequest::GetActor("act_x".into(), w())
                .url(&base())
                .is_err()
        );
    }
}
