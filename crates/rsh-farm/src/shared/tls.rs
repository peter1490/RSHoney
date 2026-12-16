//! TLS: per-session handshake capture and the TLS event with client fingerprints, and the
//! TLS a service descriptor names ([`resolve_tls`]) served with capture, from the first byte
//! ([`implicit_handshake`]) or in band ([`StartTls`], handed to an engine as its
//! `TlsUpgrader`).

use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};
use rsh_core::event::{Event, ObjectRef, Payload, Tls, TlsClient, TlsDetail, TlsHandshake};
use rsh_fingerprint::{FingerprintKind, Material, Registry};
use rsh_recorder::{BodyMeta, BodyRole};
use rsh_tls::{HandshakeInfo, PersonaUpgrader, ServerIdentity, TlsError, TlsObserver, TlsPersona};
use serde::{Deserialize, Serialize};

use super::pump::EventPush;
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

/// Observer capturing the single handshake of a session.
#[derive(Debug, Default)]
pub struct HandshakeCapture {
    slot: Mutex<Option<Captured>>,
}

impl HandshakeCapture {
    /// A fresh capture.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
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
}

/// A TLS persona and the certificate it serves.
pub struct ServiceTls {
    /// Handshake behaviour.
    pub persona: Arc<TlsPersona>,
    /// Certificate chain and key.
    pub identity: Arc<ServerIdentity>,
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
    Ok(Some(Arc::new(ServiceTls { persona, identity })))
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
    let capture = HandshakeCapture::new();
    let upgrader = PersonaUpgrader::new(tls.persona.clone(), tls.identity.clone(), ctx.env.clone())
        .with_observer(capture.clone());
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
