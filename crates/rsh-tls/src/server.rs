//! Entry point: sniff the first bytes, parse the ClientHello, negotiate the version and run
//! the version-specific handshake.

use rsh_base::{Env, TlsSummary};
use serde::Serialize;
use tokio::io::AsyncWriteExt;

use crate::codes::{CipherSuite, NamedGroup, ProtocolVersion, SignatureScheme, content, hs};
use crate::conn::{Conn, Fail, Msg};
use crate::crypto::HashAlg;
use crate::error::{TlsError, TlsErrorKind};
use crate::hello::ClientHelloInfo;
use crate::hexser;
use crate::identity::ServerIdentity;
use crate::negotiate as neg;
use crate::persona::TlsPersona;
use crate::stream::TlsStream;
use crate::suites::Bulk;
use crate::{tls12, tls13};

/// TLS 1.3 application traffic secrets, kept for `KeyUpdate`.
pub(crate) struct Tls13Keys {
    pub hash: HashAlg,
    pub bulk: Bulk,
    pub client_secret: Vec<u8>,
    pub server_secret: Vec<u8>,
}

/// Outcome of a version-specific handshake.
pub(crate) struct Established {
    pub version: u16,
    pub suite: u16,
    pub group: Option<u16>,
    pub sig_scheme: Option<u16>,
    pub alpn: Option<Vec<u8>>,
    pub sni_matched: bool,
    pub ems: bool,
    pub hello_retry: bool,
    pub server_hello_raw: Vec<u8>,
    pub initial_client_hello_raw: Option<Vec<u8>>,
    pub keylog: Vec<String>,
    pub tls13: Option<Tls13Keys>,
    pub max_fragment: usize,
}

/// Everything known about a completed handshake.
#[derive(Clone, Debug, Serialize)]
pub struct HandshakeInfo {
    /// The ClientHello the handshake completed with, as a handshake message (header
    /// included). After a HelloRetryRequest this is the second hello.
    #[serde(with = "hexser::bytes")]
    pub client_hello_raw: Vec<u8>,
    /// Parsed fields of `client_hello_raw`, in wire order.
    pub client_hello: ClientHelloInfo,
    /// The first ClientHello when a HelloRetryRequest was sent.
    #[serde(with = "hexser::opt_bytes")]
    pub initial_client_hello_raw: Option<Vec<u8>>,
    /// The ServerHello sent, as a handshake message.
    #[serde(with = "hexser::bytes")]
    pub server_hello_raw: Vec<u8>,
    /// Whether a HelloRetryRequest was sent.
    pub hello_retry: bool,
    /// Negotiated protocol version.
    pub version: ProtocolVersion,
    /// Negotiated cipher suite.
    pub cipher_suite: CipherSuite,
    /// Key-exchange group (none for static-RSA key exchange).
    pub group: Option<NamedGroup>,
    /// Scheme of the server's signature (none for static-RSA key exchange; TLS 1.0/1.1
    /// legacy signatures have none either).
    pub signature_scheme: Option<SignatureScheme>,
    /// Negotiated application protocol.
    pub alpn: Option<String>,
    /// Host name the client asked for.
    pub sni: Option<String>,
    /// Whether the SNI matched a configured identity entry.
    pub sni_matched: bool,
    /// Whether the extended master secret (RFC 7627) was used (TLS ≤ 1.2).
    pub extended_master_secret: bool,
    /// The negotiated parameters in the shared `rsh-base` form.
    pub summary: TlsSummary,
    /// NSS key-log lines (`SSLKEYLOGFILE` format) to decrypt a capture of this connection.
    pub keylog: Vec<String>,
}

/// Performs the server side of a TLS handshake on `io`, entirely as `persona` dictates.
///
/// On success the returned stream carries application data. On failure the persona's
/// reaction has already been executed (alert, silence, hang) and the connection closed; the
/// error carries the bytes the client sent.
pub async fn accept<S: rsh_base::Io>(
    io: S,
    persona: &TlsPersona,
    identity: &ServerIdentity,
    env: &dyn Env,
) -> Result<(TlsStream<S>, HandshakeInfo), TlsError> {
    if let Err(e) = persona.validate() {
        tracing::warn!(persona = %persona.name, problems = ?e.problems, "invalid TLS persona");
        let mut io = io;
        let _ = io.shutdown().await;
        return Err(TlsError {
            kind: TlsErrorKind::InvalidPersona {
                problems: e.problems,
            },
            client_bytes: Vec::new(),
            client_hello: None,
            client_hello_raw: None,
            alert_sent: None,
        });
    }
    let mut conn = Conn::new(io, persona, env);
    match run(&mut conn, identity).await {
        Ok(est) => {
            let ch = conn.client_hello.take().map(|b| *b);
            let Some(ch) = ch else {
                return Err(TlsError {
                    kind: TlsErrorKind::Internal {
                        message: "lost ClientHello".to_owned(),
                    },
                    client_bytes: std::mem::take(&mut conn.captured),
                    client_hello: None,
                    client_hello_raw: None,
                    alert_sent: None,
                });
            };
            let alpn = est
                .alpn
                .as_ref()
                .map(|a| String::from_utf8_lossy(a).into_owned());
            let suite_name = CipherSuite(est.suite).to_string();
            let summary = TlsSummary {
                version: neg::version_name(est.version),
                cipher_suite: suite_name,
                sni: ch.sni.clone(),
                alpn: alpn.clone(),
            };
            let info = HandshakeInfo {
                client_hello_raw: conn.client_hello_raw.take().unwrap_or_default(),
                sni: ch.sni.clone(),
                client_hello: ch,
                initial_client_hello_raw: est.initial_client_hello_raw.clone(),
                server_hello_raw: est.server_hello_raw.clone(),
                hello_retry: est.hello_retry,
                version: ProtocolVersion(est.version),
                cipher_suite: CipherSuite(est.suite),
                group: est.group.map(NamedGroup),
                signature_scheme: est.sig_scheme.map(SignatureScheme),
                alpn,
                sni_matched: est.sni_matched,
                extended_master_secret: est.ems,
                summary: summary.clone(),
                keylog: est.keylog.clone(),
            };
            tracing::debug!(
                persona = %persona.name,
                version = %info.summary.version,
                suite = %info.summary.cipher_suite,
                sni = ?info.sni,
                alpn = ?info.alpn,
                hello_retry = info.hello_retry,
                "TLS handshake completed"
            );
            Ok((TlsStream::new(conn, est, summary), info))
        }
        Err(fail) => {
            tracing::debug!(
                persona = %persona.name,
                kind = ?fail.kind,
                reaction = ?fail.reaction,
                "TLS handshake failed"
            );
            match &fail.reaction {
                Some(r) => conn.react(r).await,
                None => {
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_secs(2), conn.io.shutdown())
                            .await;
                }
            }
            Err(TlsError {
                kind: fail.kind,
                client_bytes: std::mem::take(&mut conn.captured),
                client_hello: conn.client_hello.take(),
                client_hello_raw: conn.client_hello_raw.take(),
                alert_sent: conn.alert_sent,
            })
        }
    }
}

async fn run<S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    identity: &ServerIdentity,
) -> Result<Established, Fail> {
    let persona = conn.persona;
    // Classify the first bytes before treating them as TLS records.
    conn.need(5).await?;
    let b0 = conn.rbuf.first().copied().unwrap_or(0);
    let b1 = conn.rbuf.get(1).copied().unwrap_or(0);
    let b2 = conn.rbuf.get(2).copied().unwrap_or(0);
    if b0 & 0x80 != 0 && b2 == 1 {
        return Err(Fail::react(
            TlsErrorKind::Sslv2Hello,
            &persona.reactions.sslv2_hello,
        ));
    }
    if b1 != 3 || !(content::CHANGE_CIPHER_SPEC..=content::HEARTBEAT).contains(&b0) {
        return Err(Fail::react(
            TlsErrorKind::NotTls,
            &persona.reactions.not_tls,
        ));
    }
    if b0 != content::HANDSHAKE && b0 != content::ALERT {
        return Err(conn.unexpected(b0, None));
    }

    let raw = match conn.next_message().await? {
        Msg::Handshake {
            typ: hs::CLIENT_HELLO,
            raw,
        } => raw,
        Msg::Handshake { typ, .. } => return Err(conn.unexpected(content::HANDSHAKE, Some(typ))),
        Msg::Ccs => return Err(conn.unexpected(content::CHANGE_CIPHER_SPEC, None)),
    };
    conn.client_hello_raw = Some(raw.clone());
    let record_version = conn.client_record_version.unwrap_or(0);
    let ch =
        ClientHelloInfo::parse(raw.get(4..).unwrap_or(&[]), record_version).map_err(|reason| {
            Fail::react(
                TlsErrorKind::MalformedHello { reason },
                &persona.reactions.malformed_hello,
            )
        })?;
    conn.client_hello = Some(Box::new(ch.clone()));

    let version = neg::select_version(persona, &ch).ok_or_else(|| {
        Fail::react(
            TlsErrorKind::UnsupportedVersion,
            &persona.reactions.unsupported_version,
        )
    })?;
    if neg::is_inappropriate_fallback(persona, &ch, version) {
        return Err(Fail::react(
            TlsErrorKind::InappropriateFallback,
            &persona.reactions.inappropriate_fallback,
        ));
    }
    if !ch.compression_methods.contains(&0) {
        return Err(Fail::react(
            TlsErrorKind::NoNullCompression,
            &persona.reactions.no_null_compression,
        ));
    }
    if version >= 0x0304 {
        tls13::handshake(conn, identity, ch).await
    } else {
        tls12::handshake(conn, identity, &ch, version).await
    }
}
