//! HTTP client shared by the ClickHouse and S3 backends: rustls with the ring provider, web
//! PKI roots plus optional extra CA certificates, no redirects, no proxy from the environment.

use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use crate::error::{StoreError, StoreResult};

/// Builds a client.
pub(crate) fn client(
    ca_pem: Option<&str>,
    connect_timeout: Duration,
    idle_per_host: usize,
) -> StoreResult<reqwest::Client> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_pem {
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let cert = cert.map_err(|e| StoreError::invalid(format!("ca_pem: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| StoreError::invalid(format!("ca_pem: {e}")))?;
        }
    }
    // ring rather than aws-lc-rs: no C toolchain dependency (the crate is pure Rust apart from
    // ring's own assembly). Post-quantum key exchange is not needed for links to our own stores.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| StoreError::invalid(format!("TLS: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .referer(false)
        .http1_only()
        .connect_timeout(connect_timeout)
        .pool_max_idle_per_host(idle_per_host)
        .pool_idle_timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| StoreError::invalid(format!("HTTP client: {e}")))
}

/// Maps a transport error.
pub(crate) fn transport_error(e: &reqwest::Error) -> StoreError {
    if e.is_timeout() {
        StoreError::Timeout(redact(e))
    } else {
        StoreError::Unavailable(redact(e))
    }
}

/// Error text without the URL (which may carry query parameters).
fn redact(e: &reqwest::Error) -> String {
    let mut s = e.to_string();
    if let Some(url) = e.url() {
        s = s.replace(url.as_str(), "<url>");
    }
    s
}

/// Reads at most `max` bytes of a response body as text (for error messages).
pub(crate) async fn bounded_text(resp: reqwest::Response, max: usize) -> String {
    use futures::StreamExt;
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else { break };
        let room = max.saturating_sub(out.len());
        out.extend_from_slice(chunk.get(..room.min(chunk.len())).unwrap_or_default());
        if out.len() >= max {
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
