//! [`rsh_base::TlsUpgrader`] on top of [`crate::accept`], for engines that upgrade in band
//! (STARTTLS, RDP, TDS, LDAP, FTP `AUTH TLS`, PostgreSQL `SSLRequest`).

use std::sync::Arc;

use rsh_base::{BoxFuture, BoxedIo, ConnInfo, Env, TlsSummary, TlsUpgrader, UpgradeError};

use crate::error::TlsError;
use crate::identity::ServerIdentity;
use crate::persona::TlsPersona;
use crate::server::{AcceptOptions, HandshakeInfo, accept_shared};
use crate::session::SessionCache;
use crate::stream::RenegotiationEvent;

/// Receives the outcome of every handshake performed by a [`PersonaUpgrader`]: the raw
/// ClientHello, its parsed fields, the ServerHello and the key-log lines, or the failure with
/// the bytes the client sent.
pub trait TlsObserver: Send + Sync + 'static {
    /// A handshake completed; the upgraded stream is being handed to the caller.
    fn handshake_completed(&self, conn: &ConnInfo, info: &HandshakeInfo);
    /// A handshake failed; the persona's reaction has been executed.
    fn handshake_failed(&self, conn: &ConnInfo, error: &TlsError);
    /// The client tried to renegotiate the established connection (TLS ≤ 1.2), whatever the
    /// outcome. Called from the stream's read path: keep it cheap.
    fn renegotiation(&self, _conn: &ConnInfo, _event: &RenegotiationEvent) {}
}

/// A [`TlsUpgrader`] serving one persona and identity.
#[derive(Clone)]
pub struct PersonaUpgrader {
    persona: Arc<TlsPersona>,
    identity: Arc<ServerIdentity>,
    env: Arc<dyn Env>,
    observer: Option<Arc<dyn TlsObserver>>,
    session_cache: Option<Arc<SessionCache>>,
}

impl std::fmt::Debug for PersonaUpgrader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersonaUpgrader")
            .field("persona", &self.persona.name)
            .finish_non_exhaustive()
    }
}

impl PersonaUpgrader {
    /// An upgrader serving `persona` with `identity`, taking time and randomness from `env`.
    pub fn new(persona: Arc<TlsPersona>, identity: Arc<ServerIdentity>, env: Arc<dyn Env>) -> Self {
        Self {
            persona,
            identity,
            env,
            observer: None,
            session_cache: None,
        }
    }

    /// Resumes TLS ≤ 1.2 sessions from `cache` and stores new ones there, as the persona's
    /// `sessions` rules allow. Share one cache between the upgraders whose clients should
    /// be able to resume each other's sessions (an FTP control connection and its data
    /// connections, every connection of a listener).
    pub fn with_session_cache(mut self, cache: Arc<SessionCache>) -> Self {
        self.session_cache = Some(cache);
        self
    }

    /// Reports every handshake to `observer`.
    pub fn with_observer(mut self, observer: Arc<dyn TlsObserver>) -> Self {
        self.observer = Some(observer);
        self
    }
}

impl TlsUpgrader for PersonaUpgrader {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let mut options = AcceptOptions::new();
            if let Some(c) = &self.session_cache {
                options = options.with_session_cache(c.clone());
            }
            if let Some(o) = &self.observer {
                options = options.with_observer(o.clone(), conn.clone());
            }
            let accepted = accept_shared(
                io,
                self.persona.clone(),
                self.identity.clone(),
                self.env.clone(),
                &options,
            )
            .await;
            match accepted {
                Ok((stream, info)) => {
                    if let Some(o) = &self.observer {
                        o.handshake_completed(conn, &info);
                    }
                    let boxed: BoxedIo = Box::new(stream);
                    Ok((boxed, info.summary))
                }
                Err(e) => {
                    if let Some(o) = &self.observer {
                        o.handshake_failed(conn, &e);
                    }
                    Err(UpgradeError(e.to_string()))
                }
            }
        })
    }
}
