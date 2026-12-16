//! TLS of a TDS surface: the persona's TLS (from `shared::tls`'s capture) handed to the engine,
//! which carries the handshake inside pre-login packets, or TLS-first in strict mode.
//!
//! Each handshake is recorded as a child stream, the ClientHello is stored, the TLS event with
//! client fingerprints goes to the bus, and later events carry the TLS summary.

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};
use rsh_proto_tds::{EncMode, StrictMode, TdsPersona};
use rsh_tls::{PersonaUpgrader, ServerIdentity, TlsPersona};

use super::dbcommon::{EventPump, StoredObject};
use super::descriptor::TlsRef;
use crate::metrics::Metrics;
use crate::services::{DecoyContext, SessionCtx};
use crate::shared::tls::{Captured, HandshakeCapture, tls_payload};
use rsh_recorder::{BodyMeta, BodyRole};

/// A TLS persona and the certificate it serves.
pub struct DbTls {
    /// Handshake behaviour.
    pub persona: Arc<TlsPersona>,
    /// Certificate chain and key.
    pub identity: Arc<ServerIdentity>,
}

impl std::fmt::Debug for DbTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbTls")
            .field("persona", &self.persona.name)
            .finish_non_exhaustive()
    }
}

/// Why the persona needs TLS, if it can answer with it.
pub fn tls_offered(persona: &TdsPersona) -> Option<String> {
    let enc = &persona.encryption;
    let modes = enc
        .answers
        .iter()
        .map(|a| a.mode)
        .chain(std::iter::once(enc.otherwise.mode));
    for m in modes {
        match m {
            EncMode::LoginOnly => return Some("an encryption answer with mode login_only".into()),
            EncMode::Full => return Some("an encryption answer with mode full".into()),
            EncMode::None | EncMode::Close => {}
        }
    }
    match persona.tls.strict {
        StrictMode::Accept | StrictMode::Require => Some("strict (TLS-first) connections".into()),
        StrictMode::Disabled => None,
    }
}

/// The TLS of the surface: its `tls` block, else the descriptor's. A persona that can answer
/// with TLS must have one; a TLS block the persona never uses is a warning.
pub fn resolve(
    ctx: &DecoyContext<'_>,
    persona: &TdsPersona,
    descriptor: Option<&TlsRef>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<DbTls>>, String> {
    let chosen = match &ctx.surface.tls {
        Some(t) => Some(TlsRef {
            tls_persona: t.tls_persona.clone(),
            certificate: t.certificate.clone(),
        }),
        None => descriptor.cloned(),
    };
    let offered = tls_offered(persona);
    let Some(r) = chosen else {
        if let Some(why) = offered {
            return Err(format!(
                "the tds persona offers TLS ({why}) but neither the surface nor the service descriptor names tls"
            ));
        }
        return Ok(None);
    };
    if offered.is_none() {
        warnings.push(format!(
            "TLS persona {} is named but the tds persona never answers with TLS",
            r.tls_persona
        ));
    }
    let tls_persona = ctx
        .catalog
        .tls_persona(&r.tls_persona)
        .map_err(|e| e.to_string())?;
    let identity = ctx
        .catalog
        .identity(&ctx.decoy.id, &ctx.persona.persona, &r.certificate)
        .map_err(|e| e.to_string())?;
    Ok(Some(Arc::new(DbTls {
        persona: tls_persona,
        identity,
    })))
}

/// The upgrader the engine gets for one session.
pub struct SessionTls {
    tls: Arc<DbTls>,
    ctx: SessionCtx,
    pump: Arc<EventPump>,
}

impl SessionTls {
    /// The upgrader of one session.
    pub fn new(tls: Arc<DbTls>, ctx: SessionCtx, pump: Arc<EventPump>) -> Self {
        Self { tls, ctx, pump }
    }

    async fn handshake(
        &self,
        io: BoxedIo,
        conn: &ConnInfo,
    ) -> Result<(BoxedIo, TlsSummary), UpgradeError> {
        let ctx = &self.ctx;
        let capture = HandshakeCapture::new();
        let upgrader = PersonaUpgrader::new(
            self.tls.persona.clone(),
            self.tls.identity.clone(),
            ctx.env.clone(),
        )
        .with_observer(capture.clone());
        let recording = ctx.recording_upgrader(Arc::new(upgrader));
        let result = tokio::select! {
            r = recording.upgrade(io, conn) => r,
            () = ctx.cancel.cancelled() => Err(UpgradeError("cancelled".into())),
        };
        if let Some(captured) = capture.take() {
            self.handshake_event(captured);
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

    /// Stores the ClientHello, then queues the TLS event referring to it.
    fn handshake_event(&self, captured: Captured) {
        let raw = match &captured {
            Captured::Completed(info) => Some(info.client_hello_raw.clone()),
            Captured::Failed {
                client_hello_raw, ..
            } => client_hello_raw.clone(),
        };
        let ctx = self.ctx.clone();
        match raw {
            Some(raw) if !raw.is_empty() => {
                let mut meta = BodyMeta::new(BodyRole::Other);
                meta.label = Some("tls-client-hello".into());
                meta.media_type = Some("application/octet-stream".into());
                self.pump.store(
                    meta,
                    raw,
                    Box::new(move |stored: Option<StoredObject>| {
                        vec![
                            ctx.emitter
                                .event(tls_payload(&captured, stored.map(|s| s.object_ref()))),
                        ]
                    }),
                );
            }
            _ => self
                .pump
                .event(ctx.emitter.event(tls_payload(&captured, None))),
        }
    }
}

impl TlsUpgrader for SessionTls {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(self.handshake(io, conn))
    }
}
