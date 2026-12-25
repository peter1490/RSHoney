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
use crate::hello::{ClientHelloInfo, HelloAnomaly, HelloError};
use crate::hexser;
use crate::identity::ServerIdentity;
use crate::negotiate as neg;
use crate::persona::{
    FirstByteRule, MAX_METHOD_LEN, PrefixedReaction, Reaction, RenegotiationPolicy, TlsPersona,
};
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
            let ch = conn.client_hello.take().map(Arc::unwrap_or_clone);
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
                client_hello: conn
                    .client_hello
                    .take()
                    .map(|ch| Box::new(Arc::unwrap_or_clone(ch))),
                client_hello_raw: conn.client_hello_raw.take(),
                alert_sent: conn.alert_sent,
            })
        }
    }
}

/// The reaction to first bytes that are no TLS record, or that the persona reads as a plain
/// connection.
async fn plain_reaction<'p, S: rsh_base::Io>(conn: &mut Conn<'p, S>) -> Result<&'p Reaction, Fail> {
    let reactions = &conn.persona.reactions;
    // A record header of major version 3 with a type TLS does not define.
    if reactions.first_byte.is_none()
        && conn.rbuf.get(1) == Some(&3)
        && let Some(reaction) = &reactions.first_record_unknown_type
    {
        return Ok(reaction);
    }
    let prefixed = |rules: &'p [PrefixedReaction], head: &[u8]| {
        rules
            .iter()
            .find(|rule| rule.prefixes.iter().any(|p| head.starts_with(p.as_bytes())))
            .map(|rule| &rule.reaction)
    };
    if let Some(reaction) = prefixed(&reactions.not_tls_prefixed, &conn.rbuf) {
        return Ok(reaction);
    }
    if let Some(methods) = &reactions.http_methods {
        if !methods.named.is_empty()
            && let Some(method) = spaced_method(conn).await?
            && let Some(rule) = methods
                .named
                .iter()
                .find(|rule| rule.methods.iter().any(|m| m.as_bytes() == method))
        {
            return Ok(&rule.reaction);
        }
        if let Some(reaction) = prefixed(&methods.prefixed, &conn.rbuf) {
            return Ok(reaction);
        }
        if let Some(reaction) = &methods.any
            && method_then_space(conn).await?
        {
            return Ok(reaction);
        }
    }
    Ok(&reactions.not_tls)
}

/// The method token the connection begins with, when a space follows it.
async fn spaced_method<S: rsh_base::Io>(conn: &mut Conn<'_, S>) -> Result<Option<Vec<u8>>, Fail> {
    for at in 0..=MAX_METHOD_LEN {
        if conn.need(at.saturating_add(1)).await.is_err() {
            return Ok(None);
        }
        match conn.rbuf.get(at) {
            Some(b' ') if at > 0 => return Ok(conn.rbuf.get(..at).map(<[u8]>::to_vec)),
            Some(b) if b.is_ascii_uppercase() || *b == b'_' || *b == b'-' => {}
            _ => return Ok(None),
        }
    }
    Ok(None)
}

/// Whether the connection begins with an HTTP request line: a method token, a space and an
/// absolute path, or `CONNECT` and a space (its target is a host and port, RFC 9110 §9.3.6).
async fn method_then_space<S: rsh_base::Io>(conn: &mut Conn<'_, S>) -> Result<bool, Fail> {
    let Some(method) = spaced_method(conn).await? else {
        return Ok(false);
    };
    if method == b"CONNECT" {
        return Ok(true);
    }
    if conn.need(method.len().saturating_add(2)).await.is_err() {
        return Ok(false);
    }
    Ok(conn.rbuf.get(method.len().saturating_add(1)) == Some(&b'/'))
}

/// Whether the first bytes are plain (by `rule`) and already no request: something other than
/// a method token, a space or the empty lines before one, within the five bytes a connection
/// is otherwise judged by.
async fn cannot_begin_a_request<S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    rule: &FirstByteRule,
) -> Result<bool, Fail> {
    conn.need(1).await?;
    if conn.rbuf.first().is_none_or(|b| rule.reads_as_tls(*b)) {
        return Ok(false);
    }
    let mut in_method = false;
    for at in 0_usize..5 {
        if conn.need(at.saturating_add(1)).await.is_err() {
            return Ok(false);
        }
        match conn.rbuf.get(at) {
            Some(b' ') if in_method => return Ok(false),
            Some(b'\r' | b'\n') if !in_method => {}
            Some(b) if b.is_ascii_uppercase() || *b == b'_' || *b == b'-' => in_method = true,
            _ => return Ok(true),
        }
    }
    Ok(false)
}

async fn run<S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    identity: &ServerIdentity,
    cache: Option<&SessionCache>,
) -> Result<Established, Fail> {
    let persona = conn.persona;
    // A server that routes on the first byte reads a plain request as it arrives.
    if let Some(rule) = persona.reactions.first_byte.as_ref()
        && cannot_begin_a_request(conn, rule).await?
    {
        let reaction = plain_reaction(conn).await?;
        return Err(Fail::react(TlsErrorKind::NotTls, reaction));
    }
    // Classify the first bytes before treating them as TLS records.
    conn.need(5).await?;
    let b0 = conn.rbuf.first().copied().unwrap_or(0);
    let b1 = conn.rbuf.get(1).copied().unwrap_or(0);
    let b2 = conn.rbuf.get(2).copied().unwrap_or(0);
    let routing = persona.reactions.first_byte.as_ref();
    let plain = routing.is_some_and(|rule| !rule.reads_as_tls(b0));
    if !plain && b0 & 0x80 != 0 && b2 == 1 {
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
        let stated = message
            .get(1..3)
            .and_then(|v| v.try_into().ok())
            .map(u16::from_be_bytes)
            .filter(|v| (0x0300..=0x0303).contains(v));
        conn.client_record_version = Some(stated.unwrap_or(0x0303));
        // As for a hello in records: one that is not taken apart states no version.
        conn.hello_version = persona
            .records
            .unread_hello_alert_version
            .map(|v| v.0)
            .or(stated);
        let ch = ClientHelloInfo::parse_sslv2(message).map_err(|refused| {
            if refused.taken_apart {
                conn.hello_version = stated;
            }
            // The cipher spec length follows the type and the version.
            let no_suites = message.get(3..5) == Some(&[0, 0]);
            malformed(persona, refused.reason, no_suites)
        })?;
        conn.hello_version = stated;
        check_framing(persona, &ch)?;
        let ch = Arc::new(ch);
        conn.client_hello = Some(ch.clone());
        let version = choose_version(persona, &ch)?;
        check_oddities(conn, &ch, version)?;
        check_extensions_block(conn, &ch, version)?;
        return tls12::handshake(conn, identity, &ch, message, version, cache).await;
    }
    let is_record = b1 == 3 && (content::CHANGE_CIPHER_SPEC..=content::HEARTBEAT).contains(&b0);
    // An alert answering the first record carries that record's version, but none above TLS
    // 1.2 (`records.first_ccs_alert_version` for a ChangeCipherSpec).
    if b1 == 3 && !plain {
        let stated = u16::from_be_bytes([b1, b2]).min(0x0303);
        conn.client_record_version = Some(
            persona
                .records
                .first_ccs_alert_version
                .filter(|_| b0 == content::CHANGE_CIPHER_SPEC)
                .map_or(stated, |v| v.0),
        );
    }
    if plain || !is_record {
        if let (Some(rule), false) = (routing, plain) {
            let high = rule.high_bit.as_ref().filter(|_| b0 & 0x80 != 0);
            if high.is_some() {
                conn.hello_version = persona.records.unread_hello_alert_version.map(|v| v.0);
            }
            return Err(Fail::react(
                TlsErrorKind::NotTls,
                high.unwrap_or(&rule.not_a_record),
            ));
        }
        let reaction = plain_reaction(conn).await?;
        return Err(Fail::react(TlsErrorKind::NotTls, reaction));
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

    // What an alert raised before the hello is read states, where the persona says.
    if b0 == content::HANDSHAKE {
        conn.hello_version = persona.records.unread_hello_alert_version.map(|v| v.0);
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
    // What an alert states from here on under `RecordVersionRule::ClientHello`: the hello's
    // version, once it has been taken apart. A header cannot state more than TLS 1.2.
    let stated = match body.get(..2) {
        Some(&[major, minor]) => Some(u16::from_be_bytes([major, minor]).min(0x0303)),
        _ => None,
    };
    // Where the persona names no version for an unread hello, the hello's serves at once.
    if conn.hello_version.is_none() {
        conn.hello_version = stated;
    }
    let ch = match parse_hello(persona, body, record_version) {
        Ok(ch) => ch,
        Err((fail, taken_apart)) => {
            if taken_apart {
                conn.hello_version = stated.or(conn.hello_version);
            }
            return Err(fail);
        }
    };
    let ch = Arc::new(ch);
    conn.client_hello = Some(ch.clone());
    check_framing(persona, &ch)?;
    conn.hello_version = stated.or(conn.hello_version);

    let version = choose_version(persona, &ch)?;
    check_oddities(conn, &ch, version)?;
    check_extensions_block(conn, &ch, version)?;
    if version >= 0x0304 {
        // Read before any HelloRetryRequest, by a server that resumes at all.
        if persona.sessions.tls13_psk_resumption
            && let Err(refusal) = crate::psk::check_offer_shape(persona, &ch)
        {
            conn.version = Some(version);
            return Err(refusal);
        }
        conn.acknowledge_limits(&persona.encrypted_extensions, &ch);
        tls13::handshake(conn, identity, ch, cache).await
    } else {
        conn.acknowledge_limits(&persona.server_hello.tls12_extensions, &ch);
        tls12::handshake(conn, identity, &ch, &raw, version, cache).await
    }
}

/// The version for a first ClientHello, after the checks that do not depend on it.
fn choose_version(persona: &TlsPersona, ch: &ClientHelloInfo) -> Result<u16, Fail> {
    let version = neg::select_version(persona, ch).ok_or_else(|| {
        let rules = &persona.reactions;
        let ssl3 =
            ch.legacy_version.0 == 0x0300 && ch.supported_versions.iter().all(|v| v.0 <= 0x0300);
        let ancient = ch.legacy_version.0 < 0x0300 && ch.supported_versions.is_empty();
        Fail::react(
            TlsErrorKind::UnsupportedVersion,
            rules
                .ssl3_hello
                .as_ref()
                .filter(|_| ssl3)
                .or(rules.pre_ssl3_hello.as_ref().filter(|_| ancient))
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
    let reaction = match reason {
        HelloError::DuplicateExtension { .. } => reactions.duplicate_extension.as_ref(),
        HelloError::EmptyList if no_suites => reactions.empty_cipher_list.as_ref(),
        HelloError::EmptyList => reactions.empty_extension_list.as_ref(),
        _ => None,
    }
    .unwrap_or(&reactions.malformed_hello);
    Fail::react(TlsErrorKind::MalformedHello { reason }, reaction)
}

/// Parses a ClientHello body as the persona reads it, first or after a HelloRetryRequest. A
/// refusal says whether the hello had been taken apart ([`Refused::taken_apart`]).
pub(crate) fn parse_hello(
    persona: &TlsPersona,
    body: &[u8],
    record_version: u16,
) -> Result<ClientHelloInfo, (Fail, bool)> {
    let recognised = (persona.reactions.duplicate_unknown_extension == Some(Reaction::Continue))
        .then_some(persona.recognised_extensions.as_slice());
    ClientHelloInfo::parse_with(body, record_version, recognised).map_err(|refused| {
        let fail = match &persona.reactions.short_hello {
            Some(reaction) if body.len() < 2 => Fail::react(
                TlsErrorKind::MalformedHello {
                    reason: refused.reason,
                },
                reaction,
            ),
            _ => malformed(persona, refused.reason, lists_no_suite(body)),
        };
        (fail, refused.taken_apart)
    })
}

/// `reactions.trailing_hello_bytes` and `reactions.refused_extension`: what is wrong with the
/// message itself, found before a version is chosen.
pub(crate) fn check_framing(persona: &TlsPersona, ch: &ClientHelloInfo) -> Result<(), Fail> {
    if let Some(reaction) = &persona.reactions.refused_extension
        && *reaction != Reaction::Continue
        && let Some(found) = ch
            .extensions
            .iter()
            .find(|e| persona.refused_extensions.contains(&e.ext_type))
    {
        return Err(Fail::react(
            TlsErrorKind::MalformedHello {
                reason: HelloError::MalformedExtension {
                    ext_type: found.ext_type,
                },
            },
            reaction,
        ));
    }
    let trailing = ch
        .anomalies
        .iter()
        .any(|a| matches!(a, HelloAnomaly::TrailingBytes { .. }));
    match &persona.reactions.trailing_hello_bytes {
        Some(reaction) if trailing && *reaction != Reaction::Continue => Err(Fail::react(
            TlsErrorKind::MalformedHello {
                reason: HelloError::Truncated,
            },
            reaction,
        )),
        _ => Ok(()),
    }
}

/// The rules for what a strict server refuses in the body of an extension. They are read once
/// the version is chosen, so their alerts carry it.
pub(crate) fn check_oddities<S: rsh_base::Io>(
    conn: &mut Conn<'_, S>,
    ch: &ClientHelloInfo,
    version: u16,
) -> Result<(), Fail> {
    let r = &conn.persona.reactions;
    let invalid_mfl = ch
        .max_fragment_length
        .is_some_and(|c| !(1..=4).contains(&c));
    for (found, rule) in [
        (invalid_mfl, &r.invalid_max_fragment_length),
        (ch.oddities.empty_list, &r.empty_extension_list),
        (ch.oddities.sni_list, &r.server_name_list),
        (ch.oddities.sni_value, &r.server_name_value),
        (ch.oddities.sni_no_body, &r.empty_server_name),
        (ch.oddities.bad_status_request, &r.malformed_status_request),
        (
            version < 0x0304 && ch.has_extension(ext::PRE_SHARED_KEY),
            &r.tls12_pre_shared_key,
        ),
    ] {
        if let (true, Some(reaction)) = (found, rule)
            && *reaction != Reaction::Continue
        {
            conn.version = Some(version);
            return Err(Fail::react(
                TlsErrorKind::MalformedHello {
                    reason: HelloError::Truncated,
                },
                reaction,
            ));
        }
    }
    Ok(())
}
