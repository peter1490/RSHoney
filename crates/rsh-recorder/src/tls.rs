//! Layered capture for TLS: a [`TlsUpgrader`] decorator that records the clear-text stream of
//! each upgrade, linked to the wire stream it runs over.
//!
//! Wire layer: the caller wraps the accepted connection with
//! [`crate::SessionHandle::wrap_connection`]; everything that crosses it — plaintext before
//! `STARTTLS`, then TLS records — is recorded there. Clear-text layer: engines receive this
//! upgrader instead of the farm's; each upgrade returns the decrypted stream wrapped in a
//! [`crate::RecordingIo`] of layer [`crate::Layer::Plaintext`] whose `parent` is the wire
//! stream. The session's TLS key log (fed by the TLS persona) makes the wire capture
//! decryptable on its own.

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};

use crate::io::StreamHandle;
use crate::session::SessionHandle;
use crate::transcript::{Initiator, Layer, StreamSpec};

/// Records the clear-text side of every TLS upgrade it performs.
pub struct RecordingTlsUpgrader {
    inner: Arc<dyn TlsUpgrader>,
    session: SessionHandle,
    parent: Option<StreamHandle>,
}

impl std::fmt::Debug for RecordingTlsUpgrader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingTlsUpgrader")
            .field("session", &self.session)
            .field("parent", &self.parent)
            .finish_non_exhaustive()
    }
}

impl RecordingTlsUpgrader {
    /// Decorates `inner`. `parent` is the wire stream the upgrades run over, if recorded.
    pub fn new(
        inner: Arc<dyn TlsUpgrader>,
        session: SessionHandle,
        parent: Option<StreamHandle>,
    ) -> Self {
        Self {
            inner,
            session,
            parent,
        }
    }
}

impl TlsUpgrader for RecordingTlsUpgrader {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let (io, summary) = self.inner.upgrade(io, conn).await?;
            if let Some(p) = &self.parent {
                p.set_tls(summary.clone());
            }
            let mut c = conn.clone();
            c.tls = Some(summary.clone());
            let spec = StreamSpec {
                conn: c,
                layer: Layer::Plaintext,
                parent: self.parent.as_ref().map(StreamHandle::id),
                initiator: Initiator::Peer,
                label: Some("tls-plaintext".to_owned()),
            };
            let wrapped: BoxedIo = Box::new(self.session.wrap(io, spec));
            Ok((wrapped, summary))
        })
    }
}
