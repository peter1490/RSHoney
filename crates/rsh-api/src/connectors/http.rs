//! The HTTP client of the connectors: to addresses the operator configured, never to one that
//! comes from data. HTTPS (HTTP to a loopback host for development), no redirect, no proxy, a
//! time limit, and a body read up to a bound.

use std::time::Duration;

use bytes::Bytes;
use rsh_publish::sink::http::{TlsTrust, rustls_client_config};
use zeroize::Zeroizing;

use crate::auth::fetch::check_url;

/// Why a connector call failed. Never quotes the URL, a header or a body.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConnectorError {
    /// The URL is not acceptable.
    #[error("refused URL")]
    Url,
    /// Transport failure or timeout.
    #[error("could not reach the other side: {0}")]
    Transport(String),
    /// Unexpected status.
    #[error("the other side answered {0}")]
    Status(u16),
    /// The body exceeds the limit.
    #[error("the answer is larger than {0} bytes")]
    TooLarge(usize),
}

/// An answer.
#[derive(Clone, Debug)]
pub struct Answer {
    /// Status (2xx).
    pub status: u16,
    /// Body, at most the bound asked for.
    pub body: Bytes,
}

/// A client for one configured system.
pub struct ConnectorHttp {
    client: reqwest::Client,
    authorization: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for ConnectorHttp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnectorHttp(..)")
    }
}

impl ConnectorHttp {
    /// A client trusting the public roots and `ca_pem`, sending `authorization` (the whole
    /// header value) when given, giving up after `timeout`.
    pub fn new(
        ca_pem: Option<String>,
        authorization: Option<Zeroizing<String>>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let trust = TlsTrust {
            builtin_roots: true,
            extra_root_pems: ca_pem.into_iter().collect(),
        };
        let tls = rustls_client_config(&trust, &[b"http/1.1"]).map_err(|e| e.to_string())?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .timeout(timeout)
            .connect_timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            // As the delivery client: nothing says what calls.
            .user_agent("connector")
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            client,
            authorization,
        })
    }

    /// Sends `method` to `url` with `headers` and `body`, answering a 2xx with at most
    /// `max_bytes` of body.
    pub async fn send(
        &self,
        method: reqwest::Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<Vec<u8>>,
        max_bytes: usize,
    ) -> Result<Answer, ConnectorError> {
        let url = check_url(url).map_err(|_| ConnectorError::Url)?;
        let mut req = self.client.request(method, url);
        if !headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("accept"))
        {
            req = req.header("accept", "application/json");
        }
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        if let Some(a) = &self.authorization {
            let mut v = reqwest::header::HeaderValue::from_str(a)
                .map_err(|_| ConnectorError::Transport("the credential is not a header".into()))?;
            v.set_sensitive(true);
            req = req.header(reqwest::header::AUTHORIZATION, v);
        }
        if let Some(b) = body {
            req = req.body(b);
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| ConnectorError::Transport(e.without_url().to_string()))?;
        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            return Err(ConnectorError::Status(status));
        }
        if resp
            .content_length()
            .is_some_and(|l| l > u64::try_from(max_bytes).unwrap_or(u64::MAX))
        {
            return Err(ConnectorError::TooLarge(max_bytes));
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| ConnectorError::Transport(e.without_url().to_string()))?
        {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(ConnectorError::TooLarge(max_bytes));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(Answer {
            status,
            body: Bytes::from(out),
        })
    }

    /// GETs `url`.
    pub async fn get(&self, url: &str, max_bytes: usize) -> Result<Bytes, ConnectorError> {
        Ok(self
            .send(reqwest::Method::GET, url, &[], None, max_bytes)
            .await?
            .body)
    }
}
