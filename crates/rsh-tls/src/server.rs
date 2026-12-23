//! Entry point: sniff the first bytes, parse the ClientHello, negotiate the version and run
//! the version-specific handshake.

use std::sync::Arc;

use rsh_base::{ConnInfo, Env, TlsSummary};
use serde::Serialize;
use tokio::io::AsyncWriteExt;

use crate::codes::{
    CipherSuite, ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme, content, ext, hs,
};
use crate::conn::{Conn, Fail, Msg};
use crate::crypto::HashAlg;
use crate::error::{TlsError, TlsErrorKind};
use crate::hello::{ClientHelloInfo, HelloError};
use crate::hexser;
use crate::identity::ServerIdentity;
use crate::negotiate as neg;
use crate::persona::{Reaction, RenegotiationPolicy, TlsPersona};
use crate::session::SessionCache;
use crate::stream::{DerivedEnv, RenegCtx, StreamCtx, TlsStream};
use crate::suites::Bulk;
use crate::upgrader::TlsObserver;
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
    /// TLS ≤ 1.2 abbreviated handshake.
    pub resumed: bool,
    /// RFC 5746 secure renegotiation holds after this handshake.
    pub secure_renegotiation: bool,
    /// `verify_data` of the client's Finished (TLS ≤ 1.2).
    pub client_verify: Vec<u8>,
    /// `verify_data` of the server's Finished (TLS ≤ 1.2).
    pub server_verify: Vec<u8>,
}

/// Everything known about a completed handshake.
#[derive(Clone, Debug, Serialize)]
pub struct HandshakeInfo {
    /// The ClientHello the handshake completed with, as a handshake message (header
    /// included). After a HelloRetryRequest this is the second hello. For an SSL
    /// 2.0-compatible hello it is that record as sent, its two-byte header included.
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
    /// Whether a cached session was resumed: an abbreviated TLS ≤ 1.2 handshake (by session
    /// ID or ticket), or TLS 1.3 with one of our tickets as PSK.
    pub resumed: bool,
    /// Whether RFC 5746 secure renegotiation was negotiated (TLS ≤ 1.2).
    pub secure_renegotiation: bool,
    /// The negotiated parameters in the shared `rsh-base` form.
    pub summary: TlsSummary,
    /// NSS key-log lines (`SSLKEYLOGFILE` format) to decrypt a capture of this connection.
    pub keylog: Vec<String>,
}

/// Optional services for a handshake beyond the persona and identity.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct AcceptOptions {
    /// Shared store of resumable sessions (TLS ≤ 1.2 sessions, TLS 1.3 tickets). Without it
    /// every handshake is a full one, whatever the persona's resumption rules.
    pub session_cache: Option<Arc<SessionCache>>,
    /// Receives post-handshake events of the connection (renegotiation attempts).
    pub observer: Option<Arc<dyn TlsObserver>>,
    /// The connection the events are reported for.
    pub conn: Option<ConnInfo>,
}

impl std::fmt::Debug for AcceptOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptOptions")
            .field("session_cache", &self.session_cache)
            .field("observer", &self.observer.is_some())
            .field("conn", &self.conn)
            .finish()
    }
}

impl AcceptOptions {
    /// No session cache, no observer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Resumes sessions from (and stores them in) `cache`, as the persona allows.
    pub fn with_session_cache(mut self, cache: Arc<SessionCache>) -> Self {
        self.session_cache = Some(cache);
        self
    }

    /// Reports post-handshake events of connection `conn` to `observer`.
    pub fn with_observer(mut self, observer: Arc<dyn TlsObserver>, conn: ConnInfo) -> Self {
        self.observer = Some(observer);
        self.conn = Some(conn);
        self
    }
}

/// Performs the server side of a TLS handshake on `io`, entirely as `persona` dictates.
///
/// On success the returned stream carries application data. On failure the persona's
/// reaction has already been executed (alert, silence, hang) and the connection closed; the
/// error carries the bytes the client sent.
///
/// Sessions are never resumed (see [`accept_with`]). If the persona accepts client
/// renegotiation, the stream keeps copies of the persona and identity, and draws later
/// randomness and time from a generator seeded from `env` (see [`accept_shared`] to share
/// them instead).
pub async fn accept<S: rsh_base::Io>(
    io: S,
    persona: &TlsPersona,
    identity: &ServerIdentity,
    env: &dyn Env,
) -> Result<(TlsStream<S>, HandshakeInfo), TlsError> {
    accept_inner(io, persona, identity, env, &AcceptOptions::default(), None).await
}

/// [`accept`] with a session cache and an observer.
pub async fn accept_with<S: rsh_base::Io>(
    io: S,
    persona: &TlsPersona,
    identity: &ServerIdentity,
    env: &dyn Env,
    options: &AcceptOptions,
) -> Result<(TlsStream<S>, HandshakeInfo), TlsError> {
    accept_inner(io, persona, identity, env, options, None).await
}

/// [`accept_with`] on shared values: a renegotiation later in the connection uses the same
/// persona, identity and environment instead of copies.
pub async fn accept_shared<S: rsh_base::Io>(
    io: S,
    persona: Arc<TlsPersona>,
    identity: Arc<ServerIdentity>,
    env: Arc<dyn Env>,
    options: &AcceptOptions,
) -> Result<(TlsStream<S>, HandshakeInfo), TlsError> {
    let owned = (persona.clone(), identity.clone(), env.clone());
    accept_inner(io, &persona, &identity, env.as_ref(), options, Some(owned)).await
}

type Owned = (Arc<TlsPersona>, Arc<ServerIdentity>, Arc<dyn Env>);

async fn accept_inner<S: rsh_base::Io>(
    io: S,
    persona: &TlsPersona,
    identity: &ServerIdentity,
    env: &dyn Env,
    options: &AcceptOptions,
    owned: Option<Owned>,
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
    match run(&mut conn, identity, options.session_cache.as_deref()).await {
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
                resumed: est.resumed,
                secure_renegotiation: est.secure_renegotiation,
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
            let rules = &persona.post_handshake;
            let reneg = (est.version < 0x0304
                && (rules.client_renegotiation != RenegotiationPolicy::Refuse
                    || rules.hello_request.is_some()))
            .then(|| {
                let (p, i, e) = owned.unwrap_or_else(|| {
                    let derived: Arc<dyn Env> = Arc::new(DerivedEnv::from_env(env));
                    (
                        Arc::new(persona.clone()),
                        Arc::new(identity.clone()),
                        derived,
                    )
                });
                RenegCtx {
                    persona: p,
                    identity: i,
                    env: e,
                    cache: options.session_cache.clone(),
                }
            });
            let observer = match (&options.observer, &options.conn) {
                (Some(o), Some(c)) => Some((o.clone(), c.clone())),
                _ => None,
            };
            let ctx = StreamCtx { reneg, observer };
            Ok((TlsStream::new(conn, est, summary, ctx), info))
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

/// The reaction to first bytes that are not a TLS record.
fn not_tls_reaction<'p>(persona: &'p TlsPersona, head: &[u8]) -> &'p Reaction {
    let reactions = &persona.reactions;
    // A record header of major version 3 with a type TLS does not define.
    if head.get(1) == Some(&3)
        && let Some(reaction) = &reactions.first_record_unknown_type
    {
        return reaction;
    }
    reactions
        .not_tls_prefixed
        .iter()
        .find(|rule| rule.prefixes.iter().any(|p| head.starts_with(p.as_bytes())))
        .map_or(&reactions.not_tls, |rule| &rule.reaction)
}

async fn run<S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    identity: &ServerIdentity,
    cache: Option<&SessionCache>,
) -> Result<Established, Fail> {
    let persona = conn.persona;
    // Classify the first bytes before treating them as TLS records.
    conn.need(5).await?;
    let b0 = conn.rbuf.first().copied().unwrap_or(0);
    let b1 = conn.rbuf.get(1).copied().unwrap_or(0);
    let b2 = conn.rbuf.get(2).copied().unwrap_or(0);
    if b0 & 0x80 != 0 && b2 == 1 {
        if persona.reactions.sslv2_hello != Reaction::Continue {
            return Err(Fail::react(
                TlsErrorKind::Sslv2Hello,
                &persona.reactions.sslv2_hello,
            ));
        }
        let record = conn.sslv2_record().await?;
        conn.client_hello_raw = Some(record.clone());
        let message = record.get(2..).unwrap_or(&[]);
        // There is no record header: what is answered before a version is chosen carries the
        // hello's, or 0x0303 when that is none a record can have.
        let claimed = message
            .get(1..3)
            .and_then(|v| v.try_into().ok())
            .map(u16::from_be_bytes);
        conn.hello_version = claimed;
        conn.client_record_version = Some(
            claimed
                .filter(|v| (0x0300..=0x0303).contains(v))
                .unwrap_or(0x0303),
        );
        let ch = ClientHelloInfo::parse_sslv2(message).map_err(|reason| {
            // The cipher spec length follows the type and the version.
            let no_suites = message.get(3..5) == Some(&[0, 0]);
            malformed(persona, reason, no_suites)
        })?;
        conn.client_hello = Some(Box::new(ch.clone()));
        let version = choose_version(persona, &ch)?;
        check_extensions_block(conn, &ch, version)?;
        return tls12::handshake(conn, identity, &ch, message, version, cache).await;
    }
    if b1 != 3 || !(content::CHANGE_CIPHER_SPEC..=content::HEARTBEAT).contains(&b0) {
        // A record header of a type TLS does not define still states a version, and an alert
        // answering it carries it, as one answering any first record does.
        if b1 == 3 && b2 <= 4 {
            conn.client_record_version = Some(u16::from_be_bytes([b1, b2]));
        }
        return Err(Fail::react(
            TlsErrorKind::NotTls,
            not_tls_reaction(persona, &conn.rbuf),
        ));
    }
    if b0 != content::HANDSHAKE && b0 != content::ALERT {
        return Err(conn.unexpected(b0, None));
    }
    if b0 == content::ALERT
        && let Some(reaction) = &persona.reactions.alert_before_hello
        && *reaction != Reaction::Continue
    {
        return Err(Fail::react(
            TlsErrorKind::UnexpectedMessage {
                content_type: b0,
                handshake_type: None,
            },
            reaction,
        ));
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
    let body = raw.get(4..).unwrap_or(&[]);
    conn.hello_version = body
        .get(..2)
        .and_then(|v| v.try_into().ok())
        .map(u16::from_be_bytes);
    let ch = ClientHelloInfo::parse(body, record_version)
        .map_err(|reason| malformed(persona, reason, lists_no_suite(body)))?;
    conn.client_hello = Some(Box::new(ch.clone()));

    let version = choose_version(persona, &ch)?;
    check_extensions_block(conn, &ch, version)?;
    if version >= 0x0304 {
        tls13::handshake(conn, identity, ch, cache).await
    } else {
        tls12::handshake(conn, identity, &ch, &raw, version, cache).await
    }
}

/// The version for a first ClientHello, after the checks that do not depend on it.
fn choose_version(persona: &TlsPersona, ch: &ClientHelloInfo) -> Result<u16, Fail> {
    let version = neg::select_version(persona, ch).ok_or_else(|| {
        let rules = &persona.reactions;
        let ssl3 =
            ch.legacy_version.0 <= 0x0300 && ch.supported_versions.iter().all(|v| v.0 <= 0x0300);
        Fail::react(
            TlsErrorKind::UnsupportedVersion,
            rules
                .ssl3_hello
                .as_ref()
                .filter(|_| ssl3)
                .unwrap_or(&rules.unsupported_version),
        )
    })?;
    if neg::is_inappropriate_fallback(persona, ch, version) {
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
    Ok(version)
}

/// `reactions.hello_without_extensions` and `reactions.hello_empty_extensions_block`.
fn check_extensions_block<S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    ch: &ClientHelloInfo,
    version: u16,
) -> Result<(), Fail> {
    if version >= 0x0304 || !ch.extensions.is_empty() {
        return Ok(());
    }
    let reactions = &conn.persona.reactions;
    let rule = if ch.has_extension_block {
        &reactions.hello_empty_extensions_block
    } else {
        &reactions.hello_without_extensions
    };
    match rule {
        Some(reaction) if *reaction != Reaction::Continue => {
            // The refusal carries the chosen version, as the server's flight would.
            conn.version = Some(version);
            Err(Fail::react(
                TlsErrorKind::MissingExtension {
                    ext_type: ExtensionType(ext::SIGNATURE_ALGORITHMS),
                },
                reaction,
            ))
        }
        _ => Ok(()),
    }
}

/// Whether the ClientHello body gets as far as an empty cipher suite list.
fn lists_no_suite(body: &[u8]) -> bool {
    // version, random, session ID.
    let session = body.get(34).copied().map_or(0, usize::from);
    let at = session.saturating_add(35);
    body.get(at..at.saturating_add(2)) == Some(&[0, 0])
}

fn malformed(persona: &TlsPersona, reason: HelloError, no_suites: bool) -> Fail {
    let reactions = &persona.reactions;
    let reaction = reactions
        .empty_cipher_list
        .as_ref()
        .filter(|_| no_suites && reason == HelloError::EmptyList)
        .unwrap_or(&reactions.malformed_hello);
    Fail::react(TlsErrorKind::MalformedHello { reason }, reaction)
}
