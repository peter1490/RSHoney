//! Outbound HTTP for the identity provider's discovery document and key set — the only
//! outbound connections the API makes, to URLs from configuration, never from a request.

use std::time::Duration;

use bytes::Bytes;
use rsh_base::BoxFuture;

/// Why a fetch failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// The URL is not acceptable (scheme, host).
    #[error("refused URL: {0}")]
    Url(String),
    /// Transport failure or timeout.
    #[error("transport: {0}")]
    Transport(String),
    /// Non-200 status.
    #[error("status {0}")]
    Status(u16),
    /// The body exceeds the limit.
    #[error("body larger than {0} bytes")]
    TooLarge(usize),
}

/// Fetches small documents over HTTPS.
pub trait HttpFetcher: Send + Sync + 'static {
    /// GETs `url`, returning at most `max_bytes` of body.
    fn get<'a>(
        &'a self,
        url: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Bytes, FetchError>>;
}

/// Checks that `url` is `https`, or `http` to a loopback host (development and tests).
pub fn check_url(url: &str) -> Result<reqwest::Url, FetchError> {
    let u = reqwest::Url::parse(url).map_err(|_| FetchError::Url("not a URL".into()))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(FetchError::Url("credentials in URL".into()));
    }
    let host = u.host_str().unwrap_or("");
    let loopback = host == "localhost"
        || host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match u.scheme() {
        "https" => Ok(u),
        "http" if loopback => Ok(u),
        _ => Err(FetchError::Url(
            "https required (http only to loopback)".into(),
        )),
    }
}

/// [`HttpFetcher`] over `reqwest` with rustls (ring provider) and the platform verifier.
pub struct ReqwestFetcher {
    client: reqwest::Client,
}

impl ReqwestFetcher {
    /// A fetcher with `timeout` per request, no redirects and no proxy.
    pub fn new(timeout: Duration) -> Result<Self, FetchError> {
        use rustls_platform_verifier::BuilderVerifierExt;
        // The ring provider without the post-quantum hybrid group is the project convention.
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| FetchError::Transport(e.to_string()))?
            .with_platform_verifier()
            .map_err(|e| FetchError::Transport(e.to_string()))?
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .timeout(timeout)
            .connect_timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| FetchError::Transport(e.to_string()))?;
        Ok(Self { client })
    }
}

impl HttpFetcher for ReqwestFetcher {
    fn get<'a>(
        &'a self,
        url: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Bytes, FetchError>> {
        Box::pin(async move {
            let u = check_url(url)?;
            let mut resp = self
                .client
                .get(u)
                .header("accept", "application/json")
                .send()
                .await
                .map_err(|e| FetchError::Transport(e.without_url().to_string()))?;
            if resp.status().as_u16() != 200 {
                return Err(FetchError::Status(resp.status().as_u16()));
            }
            if resp
                .content_length()
                .is_some_and(|l| l > u64::try_from(max_bytes).unwrap_or(u64::MAX))
            {
                return Err(FetchError::TooLarge(max_bytes));
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| FetchError::Transport(e.without_url().to_string()))?
            {
                if body.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(FetchError::TooLarge(max_bytes));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(Bytes::from(body))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_policy() {
        assert!(check_url("https://idp.example/keys").is_ok());
        assert!(check_url("http://127.0.0.1:5556/dex/keys").is_ok());
        assert!(check_url("http://localhost/x").is_ok());
        assert!(check_url("http://[::1]:80/x").is_ok());
        assert!(check_url("http://idp.example/keys").is_err());
        assert!(check_url("file:///etc/passwd").is_err());
        assert!(check_url("https://u:p@idp.example/").is_err());
    }
}
