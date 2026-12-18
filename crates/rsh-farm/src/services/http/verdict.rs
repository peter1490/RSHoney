//! NTLM/Negotiate verdicts fed back to the profile runtime.
//!
//! The HTTP session steps the NTLM/Negotiate token exchange itself (the profile language has
//! no NTLM field source), before the runtime answers the request. For the profile's routes to
//! depend on that exchange (`when: { auth: { state: accepted, extractor: <id> } }`), the
//! runtime's [`AuthPolicy`] is a [`ProfileAuth`]: a credential the profile extracts with a
//! mechanism listed in `http.ntlm_verdict_mechanisms` (for example an extractor reading the
//! `Authorization` header with `mechanism: ntlm`) takes the verdict of the exchange the same
//! request completed: `accepted` when the exchange accepted its credential, `rejected`
//! otherwise (a negotiate or challenge leg, a failed or refused exchange, no exchange at all).
//! Every other credential goes to [`HoneyAuth`] as before.
//!
//! The verdict lives only while the runtime answers that request ([`NtlmVerdicts::set`]
//! before, [`NtlmVerdicts::clear`] after), keyed by session; at most one entry per open
//! session, bounded by [`MAX_VERDICTS`].

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, ConnInfo};

use crate::shared::auth::HoneyAuth;

/// Most verdicts held at once (one per session being answered).
pub const MAX_VERDICTS: usize = 65_536;

/// The verdicts of the exchanges completed by the requests being answered, by session.
#[derive(Debug, Default)]
pub struct NtlmVerdicts {
    mechanisms: Vec<String>,
    map: Mutex<HashMap<String, AuthDecision>>,
}

impl NtlmVerdicts {
    /// Verdicts for extractors whose mechanism is one of `mechanisms` (case-insensitive).
    pub fn new(mechanisms: &[String]) -> Self {
        Self {
            mechanisms: mechanisms.iter().map(|m| m.to_ascii_lowercase()).collect(),
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Whether a credential of `mechanism` takes the exchange's verdict.
    pub fn applies(&self, mechanism: &str) -> bool {
        self.mechanisms
            .iter()
            .any(|m| m.eq_ignore_ascii_case(mechanism))
    }

    /// Records the verdict of the exchange `session`'s current request completed.
    pub fn set(&self, session: &str, decision: AuthDecision) {
        let mut m = self.map.lock();
        if m.len() < MAX_VERDICTS || m.contains_key(session) {
            m.insert(session.to_owned(), decision);
        }
    }

    /// Forgets `session`'s verdict (its request is answered).
    pub fn clear(&self, session: &str) {
        self.map.lock().remove(session);
    }

    /// The verdict for `session`'s current request: the exchange's, else a rejection.
    pub fn verdict(&self, session: &str) -> AuthDecision {
        self.map
            .lock()
            .get(session)
            .cloned()
            .unwrap_or(AuthDecision::Reject)
    }
}

/// The profile runtime's auth policy: NTLM-mechanism credentials take the session's
/// exchange verdict, everything else is [`HoneyAuth`]'s.
pub struct ProfileAuth {
    inner: Arc<HoneyAuth>,
    verdicts: Arc<NtlmVerdicts>,
}

impl std::fmt::Debug for ProfileAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileAuth")
            .field("mechanisms", &self.verdicts.mechanisms)
            .finish_non_exhaustive()
    }
}

impl ProfileAuth {
    /// `inner` with `verdicts` in front of it.
    pub fn new(inner: Arc<HoneyAuth>, verdicts: Arc<NtlmVerdicts>) -> Self {
        Self { inner, verdicts }
    }
}

impl AuthPolicy for ProfileAuth {
    fn check<'a>(
        &'a self,
        conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        if self.verdicts.applies(&credential.mechanism) {
            let d = self.verdicts.verdict(&conn.session_id);
            return Box::pin(async move { d });
        }
        self.inner.check(conn, service, credential)
    }

    fn known_password(&self, service: &str, user: &str, domain: Option<&str>) -> Option<String> {
        self.inner.known_password(service, user, domain)
    }
}
