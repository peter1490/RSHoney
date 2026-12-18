//! TLS: per-session handshake capture and the TLS event with client fingerprints, and the
//! TLS a service descriptor names ([`resolve_tls`]) served with capture, from the first byte
//! ([`implicit_handshake`]) or in band ([`StartTls`], handed to an engine as its
//! `TlsUpgrader`).
//!
//! Every [`ServiceTls`] (one per service instance, that is per listener) holds one TLS
//! session cache shared by all its handshakes ([`ServiceTls::upgrader`]): a client may
//! resume, on another connection of the same listener (an FTP data connection, a later
//! session), a TLS ≤ 1.2 session the persona's `sessions` rules let it resume. Client
//! renegotiations of an established connection are reported as `rshoney.tls` events with
//! `renegotiation` (at most [`MAX_RENEGOTIATION_EVENTS`] per handshake; later ones are
//! counted as dropped).

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use parking_lot::Mutex;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};
use rsh_core::event::{Event, ObjectRef, Payload, Tls, TlsClient, TlsDetail, TlsHandshake};
use rsh_fingerprint::{FingerprintKind, Material, Registry};
use rsh_recorder::{BodyMeta, BodyRole};
use rsh_tls::{
    HandshakeInfo, PersonaUpgrader, RenegotiationEvent, RenegotiationOutcome, ServerIdentity,
    SessionCache, TlsError, TlsObserver, TlsPersona,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::pump::EventPush;
use crate::events::Emitter;
use crate::metrics::Metrics;
use crate::services::{DecoyContext, SessionCtx, SessionEnd};

/// What a handshake produced.
#[derive(Clone, Debug)]
pub enum Captured {
    /// Completed.
    Completed(Box<HandshakeInfo>),
    /// Failed.
    Failed {
        /// Error text.
        error: String,
        /// The ClientHello handshake message, when one was read.
        client_hello_raw: Option<Vec<u8>>,
        /// Alert sent, as text.
        alert: Option<String>,
    },
}

/// Renegotiation events reported per handshake; later attempts are counted as dropped
/// events (`events_dropped`, queue [`RENEGOTIATION_QUEUE`]).
pub const MAX_RENEGOTIATION_EVENTS: u32 = 16;
/// Queue name of renegotiation events past [`MAX_RENEGOTIATION_EVENTS`].
pub const RENEGOTIATION_QUEUE: &str = "tls-renegotiation";
/// Sessions kept by a listener's TLS session cache when the descriptor does not say.
pub const DEFAULT_SESSION_CACHE: usize = 1024;

/// Where renegotiation attempts are reported.
struct Renegotiations {
    emitter: Arc<Emitter>,
    channel: Option<&'static str>,
    seen: AtomicU32,
}

/// Observer capturing the single handshake of a session, and reporting the client's later
/// renegotiations of it when built with [`HandshakeCapture::reporting`].
#[derive(Default)]
pub struct HandshakeCapture {
    slot: Mutex<Option<Captured>>,
    renegotiations: Option<Renegotiations>,
}

impl std::fmt::Debug for HandshakeCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeCapture")
            .field("reports_renegotiations", &self.renegotiations.is_some())
            .finish_non_exhaustive()
    }
}

impl HandshakeCapture {
    /// A fresh capture.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// A capture that also reports renegotiations through `emitter` (`channel`: a label
    /// such as `data` added to those events).
    pub fn reporting(emitter: Arc<Emitter>, channel: Option<&'static str>) -> Arc<Self> {
        Arc::new(Self {
            slot: Mutex::new(None),
            renegotiations: Some(Renegotiations {
                emitter,
                channel,
                seen: AtomicU32::new(0),
            }),
        })
    }

    /// Takes what was captured.
    pub fn take(&self) -> Option<Captured> {
        self.slot.lock().take()
    }
}

impl TlsObserver for HandshakeCapture {
    fn handshake_completed(&self, _conn: &ConnInfo, info: &HandshakeInfo) {
        *self.slot.lock() = Some(Captured::Completed(Box::new(info.clone())));
    }

    fn handshake_failed(&self, _conn: &ConnInfo, error: &TlsError) {
        *self.slot.lock() = Some(Captured::Failed {
            error: error.to_string(),
            client_hello_raw: error.client_hello_raw.clone(),
            alert: error.alert_sent.map(|(_, d)| format!("{d:?}")),
        });
    }

    fn renegotiation(&self, _conn: &ConnInfo, event: &RenegotiationEvent) {
        let Some(r) = &self.renegotiations else {
            return;
        };
        let n = r.seen.fetch_add(1, Ordering::Relaxed);
        if n >= MAX_RENEGOTIATION_EVENTS {
            r.emitter.event_dropped(RENEGOTIATION_QUEUE);
            return;
        }
        let mut payload = renegotiation_payload(event, n.saturating_add(1));
        if let (Some(c), Payload::Tls(t)) = (r.channel, &mut payload) {
            t.detail
                .get_or_insert_with(Default::default)
                .extra
                .insert("channel".into(), Value::String(c.into()));
        }
        let built = r.emitter.event(payload);
        let emitter = r.emitter.clone();
        // Called from the stream's read path: hand the event off without waiting.
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn(async move { emitter.emit(built).await });
            }
            Err(_) => emitter.event_dropped(RENEGOTIATION_QUEUE),
        }
    }
}

/// The TLS event of a client renegotiation attempt (`index` from 1 on the connection).
pub fn renegotiation_payload(event: &RenegotiationEvent, index: u32) -> Payload {
    let mut tls = Tls::default();
    let mut detail = TlsDetail::default();
    let (ja3_string, ja3, ja4) = client_hello_fingerprints(&event.client_hello_raw);
    detail.ja3_string = ja3_string;
    let client = tls.client.get_or_insert_with(TlsClient::default);
    client.ja3 = ja3;
    client.ja4 = ja4;
    if let Some(sni) = event.client_hello.as_ref().and_then(|h| h.sni.clone()) {
        client.server_name = Some(sni);
    }
    match &event.outcome {
        RenegotiationOutcome::Completed { cipher_suite, .. } => {
            tls.established = Some(true);
            tls.cipher = Some(format!("{cipher_suite:?}"));
        }
        RenegotiationOutcome::Refused { .. } | RenegotiationOutcome::Failed { .. } => {
            tls.established = Some(false);
        }
    }
    let mut outcome = serde_json::to_value(&event.outcome).unwrap_or(Value::Null);
    if let Value::Object(m) = &mut outcome {
        m.insert("index".into(), Value::from(index));
        m.insert(
            "client_hello_bytes".into(),
            Value::from(event.client_hello_raw.len()),
        );
    }
    detail.extra.insert("renegotiation".into(), outcome);
    Payload::Tls(TlsHandshake {
        tls,
        detail: Some(detail),
    })
}

/// Client fingerprints of a ClientHello handshake message: (JA3 string, JA3 hash, JA4).
pub fn client_hello_fingerprints(raw: &[u8]) -> (Option<String>, Option<String>, Option<String>) {
    let fps = Registry::default().fingerprints(&Material::TlsClientHello {
        bytes: raw.to_vec(),
        flavor: Default::default(),
        transport: Default::default(),
    });
    let mut ja3_string = None;
    let mut ja3 = None;
    let mut ja4 = None;
    for f in fps {
        match f.kind {
            FingerprintKind::Ja3 => {
                ja3 = Some(f.value);
                ja3_string = f.raw_string;
            }
            FingerprintKind::Ja4 => ja4 = Some(f.value),
            _ => {}
        }
    }
    (ja3_string, ja3, ja4)
}

/// The TLS event payload for a captured handshake. `client_hello_ref` is the stored
/// ClientHello (artifact digest and size), when the recorder kept it.
pub fn tls_payload(captured: &Captured, client_hello_ref: Option<ObjectRef>) -> Payload {
    let mut tls = Tls::default();
    let mut detail = TlsDetail {
        client_hello: client_hello_ref,
        ..TlsDetail::default()
    };
    let raw = match captured {
        Captured::Completed(info) => {
            let (family, version) = split_version(&info.summary.version);
            tls.version_protocol = Some(family);
            tls.version = Some(version);
            if !info.summary.cipher_suite.is_empty() {
                tls.cipher = Some(info.summary.cipher_suite.clone());
            }
            tls.next_protocol = info.alpn.clone();
            tls.established = Some(true);
            Some(info.client_hello_raw.as_slice())
        }
        Captured::Failed {
            client_hello_raw,
            alert,
            ..
        } => {
            tls.established = Some(false);
            detail.alert_sent = alert.clone();
            client_hello_raw.as_deref()
        }
    };
    if let Some(raw) = raw {
        let (ja3_string, ja3, ja4) = client_hello_fingerprints(raw);
        detail.ja3_string = ja3_string;
        let client = tls.client.get_or_insert_with(TlsClient::default);
        client.ja3 = ja3;
        client.ja4 = ja4;
    }
    if let Captured::Completed(info) = captured
        && let Some(sni) = &info.sni
    {
        tls.client
            .get_or_insert_with(TlsClient::default)
            .server_name = Some(sni.clone());
    }
    Payload::Tls(TlsHandshake {
        tls,
        detail: Some(detail),
    })
}

fn split_version(v: &str) -> (String, String) {
    // rsh-base writes "TLSv1.3"-style versions.
    let lower = v.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("tlsv")
        .or_else(|| lower.strip_prefix("tls "))
        .or_else(|| lower.strip_prefix("tls"))
        .unwrap_or(&lower);
    ("tls".to_owned(), rest.trim().to_owned())
}

// ---------------------------------------------------------------------------------------------
// The TLS a service serves
// ---------------------------------------------------------------------------------------------

/// TLS settings named by a service descriptor: a catalogue TLS persona and a certificate id
/// of the decoy's persona (or a catalogue certificate name).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRef {
    /// Catalogue TLS persona.
    pub tls_persona: String,
    /// Certificate id in the decoy persona (or catalogue certificate name).
    pub certificate: String,
    /// Sessions the listener's TLS session cache keeps (resumption as the TLS persona's
    /// `sessions` rules allow). Absent: [`DEFAULT_SESSION_CACHE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_cache: Option<usize>,
}

/// A TLS persona, the certificate it serves and the listener's session cache.
pub struct ServiceTls {
    /// Handshake behaviour.
    pub persona: Arc<TlsPersona>,
    /// Certificate chain and key.
    pub identity: Arc<ServerIdentity>,
    /// Resumable sessions, shared by every handshake of the listener.
    pub sessions: Arc<SessionCache>,
}

impl ServiceTls {
    /// A persona and identity with a fresh session cache of `capacity` sessions.
    pub fn new(persona: Arc<TlsPersona>, identity: Arc<ServerIdentity>, capacity: usize) -> Self {
        Self {
            persona,
            identity,
            sessions: Arc::new(SessionCache::new(capacity)),
        }
    }

    /// The upgrader of one handshake: the listener's session cache, `observer` reporting it.
    pub fn upgrader(
        &self,
        env: Arc<dyn rsh_base::Env>,
        observer: Arc<dyn TlsObserver>,
    ) -> PersonaUpgrader {
        PersonaUpgrader::new(self.persona.clone(), self.identity.clone(), env)
            .with_session_cache(self.sessions.clone())
            .with_observer(observer)
    }

    /// The `tls-server-end-point` channel bindings of the certificates this TLS serves,
    /// for the NTLM exchanges of connections upgraded through it.
    pub fn channel_bindings(&self) -> Arc<TlsChannelBindings> {
        Arc::new(TlsChannelBindings::new(&self.identity))
    }
}

// ---------------------------------------------------------------------------------------------
// Channel bindings (RFC 5929 tls-server-end-point)
// ---------------------------------------------------------------------------------------------

/// The certificate hash of one key of an identity entry.
struct BoundKey {
    rsa: bool,
    /// `None` when the hash function cannot be determined (RSASSA-PSS, EdDSA, unparsable).
    hash: Option<Vec<u8>>,
}

struct BoundEntry {
    names: Vec<String>,
    keys: Vec<BoundKey>,
}

/// The `tls-server-end-point` bindings of a decoy's TLS identity: the hash of the
/// certificate a connection was served (chosen by SNI, and by the cipher suite when the
/// entry has RSA and ECDSA keys). Connections without TLS, or whose certificate cannot be
/// told, have unknown bindings, which the NTLM engine never enforces.
pub struct TlsChannelBindings {
    entries: Vec<BoundEntry>,
    default_entry: usize,
    /// The exchanges always run inside this TLS (CredSSP): a connection without a TLS
    /// summary was served the default certificate.
    assume_tls: bool,
}

impl std::fmt::Debug for TlsChannelBindings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsChannelBindings")
            .field("entries", &self.entries.len())
            .finish()
    }
}

fn name_matches(pattern: &str, name: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        match name.split_once('.') {
            Some((label, rest)) => !label.is_empty() && rest.eq_ignore_ascii_case(suffix),
            None => false,
        }
    } else {
        pattern.eq_ignore_ascii_case(name)
    }
}

/// One DER TLV at the start of `b`: (tag, contents, rest).
fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let first = *b.get(1)?;
    let (len, header) = if first < 0x80 {
        (usize::from(first), 2usize)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | usize::from(*b.get(2usize.checked_add(i)?)?);
        }
        (len, 2usize.checked_add(n)?)
    };
    let end = header.checked_add(len)?;
    Some((tag, b.get(header..end)?, b.get(end..)?))
}

/// The signature algorithm OID (contents) of a DER certificate.
fn signature_oid(cert: &[u8]) -> Option<&[u8]> {
    let (tag, body, _) = der_tlv(cert)?;
    if tag != 0x30 {
        return None;
    }
    let (_, _tbs, rest) = der_tlv(body)?;
    let (tag, alg, _) = der_tlv(rest)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, oid, _) = der_tlv(alg)?;
    (tag == 0x06).then_some(oid)
}

fn single(r: &[u8]) -> Option<u8> {
    match r {
        [b] => Some(*b),
        _ => None,
    }
}

/// The RFC 5929 §4.1 hash of a certificate: the signature's hash function, SHA-256 for MD5
/// and SHA-1; `None` when it cannot be told.
fn end_point_hash(cert: &[u8]) -> Option<Vec<u8>> {
    use sha2::{Digest, Sha256, Sha384, Sha512};
    // 1.2.840.113549.1.1.{4,5,11,12,13,14}, 1.2.840.10045.4.1, 1.2.840.10045.4.3.{1,2,3,4}
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
    const ECDSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
    const ECDSA_SHA2: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03];
    enum H {
        S256,
        S384,
        S512,
    }
    let oid = signature_oid(cert)?;
    let h = if oid == ECDSA_SHA1 {
        H::S256
    } else if let Some(last) = oid.strip_prefix(RSA).and_then(single) {
        match last {
            4 | 5 | 11 | 14 => H::S256,
            12 => H::S384,
            13 => H::S512,
            _ => return None,
        }
    } else if let Some(last) = oid.strip_prefix(ECDSA_SHA2).and_then(single) {
        match last {
            1 | 2 => H::S256,
            3 => H::S384,
            4 => H::S512,
            _ => return None,
        }
    } else {
        return None;
    };
    Some(match h {
        H::S256 => Sha256::digest(cert).to_vec(),
        H::S384 => Sha384::digest(cert).to_vec(),
        H::S512 => Sha512::digest(cert).to_vec(),
    })
}

impl TlsChannelBindings {
    /// The bindings of every certificate of `identity`.
    pub fn new(identity: &ServerIdentity) -> Self {
        let entries = identity
            .entries
            .iter()
            .map(|e| BoundEntry {
                names: e.names.clone(),
                keys: e
                    .keys
                    .iter()
                    .map(|k| BoundKey {
                        rsa: k.key.kind() == rsh_tls::KeyKind::Rsa,
                        hash: k.chain.first().and_then(|c| end_point_hash(c)),
                    })
                    .collect(),
            })
            .collect();
        Self {
            entries,
            default_entry: identity.default_entry,
            assume_tls: false,
        }
    }

    /// For exchanges that only ever run inside this TLS (CredSSP): a connection whose TLS
    /// summary the engine does not pass on is taken to have the default certificate (when
    /// its entry has a single key).
    pub fn assume_tls(mut self) -> Self {
        self.assume_tls = true;
        self
    }

    fn default_hash(&self) -> Option<&[u8]> {
        match self.entries.get(self.default_entry)?.keys.as_slice() {
            [only] => only.hash.as_deref(),
            _ => None,
        }
    }

    /// The certificate hash a connection with `tls` was served, when it can be told.
    pub fn certificate_hash(&self, tls: &TlsSummary) -> Option<&[u8]> {
        let entry = tls
            .sni
            .as_deref()
            .and_then(|sni| {
                self.entries
                    .iter()
                    .find(|e| e.names.iter().any(|n| name_matches(n, sni)))
            })
            .or_else(|| self.entries.get(self.default_entry))?;
        let key = match entry.keys.as_slice() {
            [only] => only,
            [] => return None,
            several => {
                // TLS ≤ 1.2 suites name the authentication algorithm; TLS 1.3 suites do not.
                let suite = tls.cipher_suite.to_ascii_uppercase();
                let rsa = if suite.contains("_ECDSA_") {
                    false
                } else if suite.contains("_RSA_") {
                    true
                } else {
                    return None;
                };
                several.iter().find(|k| k.rsa == rsa)?
            }
        };
        key.hash.as_deref()
    }
}

impl rsh_proto_ntlm::ChannelBindingSource for TlsChannelBindings {
    fn channel_bindings(
        &self,
        conn: &ConnInfo,
        _service: &str,
    ) -> Option<rsh_proto_ntlm::ChannelBindings> {
        let hash = match conn.tls.as_ref() {
            Some(tls) => self.certificate_hash(tls)?,
            None if self.assume_tls => self.default_hash()?,
            None => return None,
        };
        Some(rsh_proto_ntlm::ChannelBindings::tls_server_end_point(hash))
    }
}

impl std::fmt::Debug for ServiceTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceTls")
            .field("persona", &self.persona.name)
            .finish_non_exhaustive()
    }
}

/// The TLS of the surface: its `tls` block, else `fallback` (the descriptor's, or an
/// override for the surface's protocol). `None` when neither names one. A TLS persona that
/// offers ALPN on a non-HTTP surface is a warning.
pub fn resolve_tls(
    ctx: &DecoyContext<'_>,
    fallback: Option<&TlsRef>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<ServiceTls>>, String> {
    let chosen = match &ctx.surface.tls {
        Some(t) => Some(TlsRef {
            tls_persona: t.tls_persona.clone(),
            certificate: t.certificate.clone(),
            session_cache: fallback.and_then(|f| f.session_cache),
        }),
        None => fallback.cloned(),
    };
    let Some(r) = chosen else {
        return Ok(None);
    };
    let persona = ctx
        .catalog
        .tls_persona(&r.tls_persona)
        .map_err(|e| e.to_string())?;
    if !persona.alpn.protocols.is_empty() {
        warnings.push(format!(
            "TLS persona {} offers ALPN {:?} on a {} surface",
            r.tls_persona, persona.alpn.protocols, ctx.surface.protocol
        ));
    }
    let identity = ctx
        .catalog
        .identity(&ctx.decoy.id, &ctx.persona.persona, &r.certificate)
        .map_err(|e| e.to_string())?;
    let capacity = r.session_cache.unwrap_or(DEFAULT_SESSION_CACHE);
    Ok(Some(Arc::new(ServiceTls::new(persona, identity, capacity))))
}

/// Stores the captured ClientHello and builds the TLS event.
async fn handshake_event(capture: &HandshakeCapture, ctx: &SessionCtx) -> Option<Event> {
    let captured = capture.take()?;
    let raw = match &captured {
        Captured::Completed(info) => Some(info.client_hello_raw.clone()),
        Captured::Failed {
            client_hello_raw, ..
        } => client_hello_raw.clone(),
    };
    let reference = match raw {
        Some(raw) if !raw.is_empty() => {
            let mut meta = BodyMeta::new(BodyRole::Other);
            meta.label = Some("tls-client-hello".into());
            meta.media_type = Some("application/octet-stream".into());
            match ctx.recorder.store_body(meta, &raw).await {
                Ok(entry) => Some(ObjectRef {
                    sha256: Some(entry.sha256.to_hex()),
                    size: Some(entry.size),
                    truncated: entry.truncated.then_some(true),
                    ..ObjectRef::default()
                }),
                Err(e) => {
                    tracing::debug!(error = %e, "client hello not stored");
                    None
                }
            }
        }
        _ => None,
    };
    Some(ctx.emitter.event(tls_payload(&captured, reference)))
}

/// One server handshake with capture: the clear text is recorded as a child stream, the TLS
/// event goes through `events` (in order with what the engine queued), and the session's
/// events carry the TLS summary afterwards. Cancelling the session aborts it.
pub async fn handshake(
    tls: &ServiceTls,
    io: BoxedIo,
    conn: &ConnInfo,
    ctx: &SessionCtx,
    events: &dyn EventPush,
) -> Result<(BoxedIo, TlsSummary), UpgradeError> {
    let capture = HandshakeCapture::reporting(ctx.emitter.clone(), None);
    let upgrader = tls.upgrader(ctx.env.clone(), capture.clone());
    let recording = ctx.recording_upgrader(Arc::new(upgrader));
    let result = tokio::select! {
        r = recording.upgrade(io, conn) => r,
        () = ctx.cancel.cancelled() => Err(UpgradeError("cancelled".into())),
    };
    if let Some(event) = handshake_event(&capture, ctx).await {
        events.push_event(event).await;
    }
    match result {
        Ok((io, summary)) => {
            Metrics::inc(&ctx.metrics.tls_handshakes);
            ctx.emitter.set_tls(summary.clone());
            Ok((io, summary))
        }
        Err(e) => {
            Metrics::inc(&ctx.metrics.tls_failures);
            tracing::debug!(error = %e, "TLS handshake failed");
            Err(e)
        }
    }
}

/// TLS from the first byte (`smtps`, `imaps`, `ldaps`…). On success the returned
/// [`ConnInfo`] carries the TLS summary.
pub async fn implicit_handshake(
    tls: &ServiceTls,
    io: BoxedIo,
    ctx: &SessionCtx,
    events: &dyn EventPush,
) -> Result<(BoxedIo, ConnInfo), SessionEnd> {
    let conn = ctx.emitter.conn();
    match handshake(tls, io, &conn, ctx, events).await {
        Ok((io, _)) => Ok((io, ctx.emitter.conn())),
        Err(_) if ctx.cancel.is_cancelled() => Err(SessionEnd::reason("cancelled")),
        Err(_) => Err(SessionEnd::reason("tls_failed")),
    }
}

/// The in-band upgrader (STARTTLS, STLS, LDAP StartTLS, database TLS requests) handed to an
/// engine for one session.
pub struct StartTls {
    tls: Arc<ServiceTls>,
    ctx: SessionCtx,
    events: Arc<dyn EventPush>,
}

impl std::fmt::Debug for StartTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartTls")
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

impl StartTls {
    /// The upgrader of one session; the TLS event goes through `events`.
    pub fn new(tls: Arc<ServiceTls>, ctx: SessionCtx, events: Arc<dyn EventPush>) -> Self {
        Self { tls, ctx, events }
    }
}

impl TlsUpgrader for StartTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(handshake(
            &self.tls,
            io,
            conn,
            &self.ctx,
            self.events.as_ref(),
        ))
    }
}
