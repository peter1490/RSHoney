//! The conversation runner shared by the capture program (`examples/capture_reference.rs`,
//! which drives a lab reference) and the replay tests (which drive this crate's engines).
//!
//! Both sides run the same scenarios with the same read rules, so a difference between the two
//! transcripts is a difference between the two servers.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// How long the reader waits after the last byte before the reply counts as complete.
pub const DEFAULT_QUIET_MS: u64 = 400;
/// How long the reader waits for the first byte of a reply.
pub const DEFAULT_WAIT_MS: u64 = 45_000;
/// Largest reply kept.
const MAX_REPLY: usize = 1 << 20;

/// A byte stream to either server.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// The listener a scenario talks to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    /// Port 143.
    Imap,
    /// Port 993, TLS from the start.
    Imaps,
    /// Port 110.
    Pop3,
    /// Port 995, TLS from the start.
    Pop3s,
}

impl Service {
    /// TLS is negotiated before the greeting.
    pub fn implicit_tls(self) -> bool {
        matches!(self, Self::Imaps | Self::Pop3s)
    }
}

/// A set of conversations.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenarios {
    /// The conversations.
    pub scenarios: Vec<Scenario>,
}

/// One connection's conversation.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Name used by the transcripts and the provenance table.
    pub id: String,
    /// Listener.
    pub service: Service,
    /// What the conversation shows.
    #[serde(default)]
    pub note: String,
    /// Too slow for the default test run (minutes of real time on the reference).
    #[serde(default)]
    pub slow: bool,
    /// The steps after the greeting.
    #[serde(default)]
    pub steps: Vec<Step>,
}

/// One thing the client does.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// A line; CRLF is appended.
    #[serde(default)]
    pub send: Option<String>,
    /// Bytes as written, one `char` (at most `U+00FF`) per byte.
    #[serde(default)]
    pub raw: Option<String>,
    /// A run of one byte followed by CRLF (`{byte: "a", count: 100}`), for over-long lines.
    #[serde(default)]
    pub flood: Option<Flood>,
    /// Upgrade to TLS after the reply to this step.
    #[serde(default)]
    pub starttls: bool,
    /// Quiet time that ends the reply.
    #[serde(default)]
    pub quiet_ms: Option<u64>,
    /// Longest wait for the first byte.
    #[serde(default)]
    pub wait_ms: Option<u64>,
    /// Do not wait for a reply at all.
    #[serde(default)]
    pub no_read: bool,
    /// Opens another connection of this name and reads its greeting.
    #[serde(default)]
    pub open: Option<String>,
    /// The listener `open` connects to (the scenario's when absent).
    #[serde(default)]
    pub service: Option<Service>,
    /// The connection this step talks to (the first one when absent).
    #[serde(default)]
    pub on: Option<String>,
}

/// See [`Step::flood`].
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flood {
    /// The repeated byte, as a one-character string.
    pub byte: String,
    /// Repetitions.
    pub count: usize,
    /// Text before the run.
    #[serde(default)]
    pub prefix: String,
}

/// What the client saw.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exchange {
    /// What was sent (`None` for the greeting); over-long runs are abbreviated.
    pub sent: Option<String>,
    /// What came back, one `char` per byte.
    pub recv: String,
    /// Milliseconds until the first byte (or until the end of the wait).
    pub ms: u64,
    /// The server closed the connection.
    pub eof: bool,
    /// The connection this happened on (absent for the first one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
}

/// One scenario's observations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transcript {
    /// The scenario.
    pub id: String,
    /// The greeting, then one entry per step.
    pub exchanges: Vec<Exchange>,
}

/// All observations of a capture or a replay.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Transcripts {
    /// One per scenario.
    pub transcripts: Vec<Transcript>,
}

impl Transcripts {
    /// The transcript of `id`.
    pub fn get(&self, id: &str) -> Option<&Transcript> {
        self.transcripts.iter().find(|t| t.id == id)
    }
}

/// One byte per `char`, so that any reply survives JSON.
pub fn latin1(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c)).collect()
}

async fn read_reply<S: Stream + ?Sized>(
    io: &mut S,
    quiet: Duration,
    wait: Duration,
) -> (Vec<u8>, u64, bool) {
    let start = tokio::time::Instant::now();
    let mut out = Vec::new();
    let mut first_ms = None;
    let mut eof = false;
    let mut chunk = [0u8; 8192];
    loop {
        let limit = if out.is_empty() { wait } else { quiet };
        match tokio::time::timeout(limit, io.read(&mut chunk)).await {
            Err(_) => break,
            Ok(Ok(0) | Err(_)) => {
                eof = true;
                break;
            }
            Ok(Ok(n)) => {
                first_ms
                    .get_or_insert_with(|| u64::try_from(start.elapsed().as_millis()).unwrap_or(0));
                out.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
                if out.len() > MAX_REPLY {
                    break;
                }
            }
        }
    }
    let ms = first_ms.unwrap_or_else(|| u64::try_from(start.elapsed().as_millis()).unwrap_or(0));
    (out, ms, eof)
}

#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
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

/// A TLS client that accepts any certificate (lab and tests only).
pub async fn client_tls<S: Stream + 'static>(io: S) -> std::io::Result<Box<dyn Stream>> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(std::io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("mail.northwind-trading.example")
        .map_err(std::io::Error::other)?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, io)
        .await?;
    Ok(Box::new(tls))
}

fn step_bytes(step: &Step) -> (Vec<u8>, String) {
    if let Some(s) = &step.send {
        let mut b = s.clone().into_bytes();
        b.extend_from_slice(b"\r\n");
        return (b, format!("{s}\r\n"));
    }
    if let Some(f) = &step.flood {
        let byte = f.byte.bytes().next().unwrap_or(b'a');
        let mut b = f.prefix.clone().into_bytes();
        b.extend(std::iter::repeat_n(byte, f.count));
        b.extend_from_slice(b"\r\n");
        return (
            b,
            format!("{}<{} x {:?}>\r\n", f.prefix, f.count, f.byte.as_str()),
        );
    }
    let raw = step.raw.clone().unwrap_or_default();
    let bytes = raw
        .chars()
        .map(|c| u8::try_from(c).expect("raw holds bytes"))
        .collect();
    (bytes, raw)
}

/// One connection of a conversation: implicit TLS is negotiated here.
async fn open(
    service: Service,
    connect: &mut impl AsyncFnMut(Service) -> std::io::Result<Box<dyn Stream>>,
) -> std::io::Result<Box<dyn Stream>> {
    let io = connect(service).await?;
    Ok(if service.implicit_tls() {
        client_tls(io).await?
    } else {
        io
    })
}

/// Runs one scenario; `connect` reaches a listener of the server (plaintext: TLS for the
/// implicit-TLS services is negotiated here).
pub async fn run_scenario(
    sc: &Scenario,
    mut connect: impl AsyncFnMut(Service) -> std::io::Result<Box<dyn Stream>>,
) -> std::io::Result<Transcript> {
    let first = String::new();
    let mut conns = std::collections::BTreeMap::new();
    conns.insert(first.clone(), open(sc.service, &mut connect).await?);
    let mut exchanges = Vec::new();
    let quiet = Duration::from_millis(DEFAULT_QUIET_MS);
    let wait = Duration::from_millis(DEFAULT_WAIT_MS);
    let greeting = async |name: &str,
                          conns: &mut std::collections::BTreeMap<String, Box<dyn Stream>>,
                          exchanges: &mut Vec<Exchange>| {
        if let Some(io) = conns.get_mut(name) {
            let (recv, ms, eof) = read_reply(&mut **io, quiet, wait).await;
            exchanges.push(Exchange {
                sent: None,
                recv: latin1(&recv),
                ms,
                eof,
                on: (!name.is_empty()).then(|| name.to_owned()),
            });
        }
    };
    greeting("", &mut conns, &mut exchanges).await;
    for step in &sc.steps {
        if let Some(name) = &step.open {
            let service = step.service.unwrap_or(sc.service);
            conns.insert(name.clone(), open(service, &mut connect).await?);
            greeting(name, &mut conns, &mut exchanges).await;
            continue;
        }
        let name = step.on.clone().unwrap_or_default();
        let Some(mut io) = conns.remove(&name) else {
            return Err(std::io::Error::other(format!(
                "{}: no connection {name:?}",
                sc.id
            )));
        };
        let on = step.on.clone();
        let (bytes, shown) = step_bytes(step);
        if !bytes.is_empty() {
            // A server that has gone away is an observation, not an error.
            let _ = io.write_all(&bytes).await;
            let _ = io.flush().await;
        }
        if step.no_read {
            exchanges.push(Exchange {
                sent: Some(shown),
                recv: String::new(),
                ms: 0,
                eof: false,
                on,
            });
            conns.insert(name, io);
            continue;
        }
        let quiet = Duration::from_millis(step.quiet_ms.unwrap_or(DEFAULT_QUIET_MS));
        let wait = Duration::from_millis(step.wait_ms.unwrap_or(DEFAULT_WAIT_MS));
        let (recv, ms, eof) = read_reply(&mut *io, quiet, wait).await;
        exchanges.push(Exchange {
            sent: Some(shown),
            recv: latin1(&recv),
            ms,
            eof,
            on,
        });
        if step.starttls {
            io = client_tls(io).await?;
        }
        conns.insert(name, io);
    }
    Ok(Transcript {
        id: sc.id.clone(),
        exchanges,
    })
}
