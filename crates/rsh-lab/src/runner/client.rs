//! The worker's only connection: outbound, to the control plane (docs/02: the control plane
//! never connects to the lab). HTTPS, or HTTP to this machine; no redirect, no proxy, bounded
//! answers.

use std::time::Duration;

use base64::Engine as _;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::wire::{
    ArtifactAnswer, ArtifactUpload, ClaimAnswer, ClaimRequest, ClaimedJob, CorporaPublished,
    CorpusPublication, InputRequest, JobKind, LabBytes, LeaseRequest, Report, ResultAnswer,
    ResultRequest, WaitingAnswer,
};

/// Largest answer read from the control plane.
const MAX_ANSWER_BYTES: usize = 2 << 20;
/// Largest report sent: the control plane takes 1 MiB by default.
pub const MAX_REPORT_BYTES: usize = 900 << 10;
/// Longest one request may take.
const TIMEOUT: Duration = Duration::from_secs(60);
/// Tries of a request the control plane asked to wait for.
const TRIES: u32 = 4;
/// Longest wait before a retry.
const MAX_WAIT: Duration = Duration::from_secs(30);

/// A failed call. Never carries the token.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The server address is not acceptable.
    #[error("refused server URL: {0}")]
    Url(&'static str),
    /// The token does not look like a lab worker token.
    #[error("not a lab worker token (rshl_…)")]
    Token,
    /// No answer.
    #[error("control plane: {0}")]
    Transport(String),
    /// The control plane refused.
    #[error("control plane answered {status}: {body}")]
    Status {
        /// HTTP status.
        status: u16,
        /// Beginning of the answer.
        body: String,
    },
    /// The answer could not be read.
    #[error("control plane answer: {0}")]
    Answer(String),
}

impl CallError {
    /// The status the control plane answered.
    pub fn status(&self) -> Option<u16> {
        match self {
            CallError::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// Checks the server address: `https`, or `http` to this machine, without credentials.
pub fn server_url(url: &str) -> Result<reqwest::Url, CallError> {
    let u = reqwest::Url::parse(url).map_err(|_| CallError::Url("not a URL"))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(CallError::Url("credentials in the URL"));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(CallError::Url("a query or fragment"));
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
        _ => Err(CallError::Url("https required (http only to this machine)")),
    }
}

/// The lab worker's token.
#[derive(Clone)]
pub struct Token(String);

impl Token {
    /// Takes a token as `POST /api/v1/lab/workers` gave it.
    pub fn new(token: &str) -> Result<Self, CallError> {
        let t = token.trim();
        let ok =
            t.len() <= 512 && t.starts_with("rshl_") && t.bytes().all(|b| b.is_ascii_graphic());
        if ok {
            Ok(Token(t.to_owned()))
        } else {
            Err(CallError::Token)
        }
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(…)")
    }
}

/// The lab routes of one control plane.
#[derive(Debug)]
pub struct Api {
    http: reqwest::Client,
    base: String,
    token: Token,
}

impl Api {
    /// A client of the control plane at `server`.
    pub fn new(server: &str, token: Token) -> Result<Self, CallError> {
        use rustls_platform_verifier::BuilderVerifierExt;
        let url = server_url(server)?;
        // The ring provider without the post-quantum hybrid group is the project convention.
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| CallError::Transport(e.to_string()))?
            .with_platform_verifier()
            .map_err(|e| CallError::Transport(e.to_string()))?
            .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .timeout(TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| CallError::Transport(e.to_string()))?;
        Ok(Self {
            http,
            base: url.as_str().trim_end_matches('/').to_owned(),
            token,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1/lab/worker/{path}", self.base)
    }

    /// POSTs `body` and returns the answer's bytes.
    async fn post<B: Serialize + Sync>(&self, path: &str, body: &B) -> Result<Vec<u8>, CallError> {
        let body = serde_json::to_vec(body).map_err(|e| CallError::Answer(e.to_string()))?;
        let url = self.url(path);
        self.send(|| {
            self.http
                .post(&url)
                .header("content-type", "application/json")
                .body(body.clone())
        })
        .await
    }

    /// Sends a request with the worker's key and returns the answer's bytes. Waits and tries
    /// again when the control plane asks to (429, 503).
    async fn send(
        &self,
        request: impl Fn() -> reqwest::RequestBuilder,
    ) -> Result<Vec<u8>, CallError> {
        let mut tries = 0u32;
        loop {
            tries = tries.saturating_add(1);
            let mut answer = request()
                .bearer_auth(&self.token.0)
                .send()
                .await
                .map_err(|e| CallError::Transport(e.without_url().to_string()))?;
            let status = answer.status().as_u16();
            if matches!(status, 429 | 503) && tries < TRIES {
                let wait = answer
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    .map_or(Duration::from_secs(u64::from(tries)), Duration::from_secs);
                tokio::time::sleep(wait.min(MAX_WAIT)).await;
                continue;
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = answer
                .chunk()
                .await
                .map_err(|e| CallError::Transport(e.without_url().to_string()))?
            {
                if bytes.len().saturating_add(chunk.len()) > MAX_ANSWER_BYTES {
                    return Err(CallError::Answer("too large".into()));
                }
                bytes.extend_from_slice(&chunk);
            }
            if !(200..300).contains(&status) {
                return Err(CallError::Status {
                    status,
                    body: crate::util::escape_bytes(&bytes, 300),
                });
            }
            return Ok(bytes);
        }
    }

    async fn call<B: Serialize + Sync, A: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<A, CallError> {
        let bytes = self.post(path, body).await?;
        serde_json::from_slice(&bytes).map_err(|e| CallError::Answer(e.to_string()))
    }

    /// The kinds a claim would find work for. Reading this changes nothing.
    pub async fn waiting(&self) -> Result<Vec<String>, CallError> {
        let url = self.url("waiting");
        let bytes = self.send(|| self.http.get(&url)).await?;
        let answer: WaitingAnswer =
            serde_json::from_slice(&bytes).map_err(|e| CallError::Answer(e.to_string()))?;
        Ok(answer.kinds)
    }

    /// Takes the oldest job of `kinds`, if there is one.
    pub async fn claim(
        &self,
        kinds: &[JobKind],
        lease_seconds: u64,
    ) -> Result<Option<ClaimedJob>, CallError> {
        let answer: ClaimAnswer = self
            .call(
                "claim",
                &ClaimRequest {
                    kinds: kinds.to_vec(),
                    lease_seconds,
                },
            )
            .await?;
        if let Some(job) = &answer.job
            && !id_ok(&job.id)
        {
            return Err(CallError::Answer("not a job identifier".into()));
        }
        Ok(answer.job)
    }

    /// Renews the lease of a job.
    pub async fn heartbeat(&self, job: &str, lease: &str) -> Result<(), CallError> {
        self.post(&format!("jobs/{job}/heartbeat"), &LeaseRequest { lease })
            .await
            .map(|_| ())
    }

    /// Reads one input of a job: the bytes stored under `sha256`, verified. `None` when the
    /// control plane holds no such object.
    pub async fn input(
        &self,
        job: &str,
        lease: &str,
        sha256: &str,
    ) -> Result<Option<Vec<u8>>, CallError> {
        let answer: LabBytes = match self
            .call(
                &format!("jobs/{job}/inputs"),
                &InputRequest { lease, sha256 },
            )
            .await
        {
            Err(e) if e.status() == Some(404) => return Ok(None),
            answer => answer?,
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(answer.data_b64.as_bytes())
            .map_err(|_| CallError::Answer("not base64".into()))?;
        if crate::util::sha256_hex(&bytes) != sha256 {
            return Err(CallError::Answer(
                "the bytes do not match their SHA-256".into(),
            ));
        }
        Ok(Some(bytes))
    }

    /// Uploads one answer of the reference; returns its digest.
    pub async fn upload(&self, job: &str, lease: &str, bytes: &[u8]) -> Result<String, CallError> {
        let answer: ArtifactAnswer = self
            .call(
                &format!("jobs/{job}/artifacts"),
                &ArtifactUpload {
                    lease,
                    data_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
                },
            )
            .await?;
        Ok(answer.sha256)
    }

    /// Reports the result of a job; returns the state the job is left in.
    pub async fn result(
        &self,
        job: &str,
        lease: &str,
        report: &Report,
    ) -> Result<String, CallError> {
        let answer: ResultAnswer = self
            .call(
                &format!("jobs/{job}/result"),
                &ResultRequest { lease, report },
            )
            .await?;
        Ok(answer.state)
    }

    /// Publishes the lab's probe sets.
    pub async fn corpora(&self, sets: &CorpusPublication) -> Result<CorporaPublished, CallError> {
        self.call("corpora", sets).await
    }
}

/// An identifier that can be part of a path and of a file name.
pub fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_url_policy() {
        assert!(server_url("https://console.example.test").is_ok());
        assert!(server_url("https://console.example.test/rshoney/").is_ok());
        assert!(server_url("http://127.0.0.1:8080").is_ok());
        assert!(server_url("http://[::1]:8080").is_ok());
        assert!(server_url("http://localhost:1").is_ok());
        for bad in [
            "http://console.example.test",
            "http://10.0.0.1:8080",
            "ftp://127.0.0.1",
            "https://user:pass@console.example.test",
            "https://console.example.test/?token=x",
            "not a url",
        ] {
            assert!(server_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_token_is_a_lab_token_and_never_printed() {
        let t = Token::new("rshl_abc_def\n").unwrap();
        assert_eq!(format!("{t:?}"), "Token(…)");
        assert!(Token::new("rshk_abc").is_err());
        assert!(Token::new("rshl_a b").is_err());
        assert!(Token::new("rshl_a\r\nx: y").is_err());
        let api = Api::new("http://127.0.0.1:1", t).unwrap();
        assert!(!format!("{api:?}").contains("abc_def"));
    }

    #[test]
    fn identifiers_stay_one_path_segment() {
        assert!(id_ok("lbr_01HZX-9"));
        for bad in ["", "a/b", "..", "a.b", "a b", "a%2f"] {
            assert!(!id_ok(bad), "{bad}");
        }
    }
}
