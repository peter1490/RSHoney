//! Credentials: whether a persona has accounts for a service, the NTLM/SPNEGO exchange
//! factory a descriptor names, credential events, and [`SecretGuard`], which keeps the
//! persona's passwords out of what a service puts in its events.
//!
//! The session [`Emitter`](crate::events::Emitter) redacts every published event as a last
//! line ([`HoneyAuth::redact_json`]); the guard redacts at the source, where the service still
//! knows the structure (a SQL literal becomes `'[redacted]'`, a credential's secret becomes
//! `redacted` with the reason), so the event says what was hidden.

use std::sync::Arc;

use rsh_base::{
    AuthDecision, AuthPolicy, CapturedCredential, CapturedSecret, TokenExchangeFactory,
};
use rsh_core::event::{CredentialAttempt, Event, Payload, SecretField};
use serde_json::{Map, Value};

use super::auth::{HoneyAuth, REDACTED};
use crate::services::{DecoyContext, SessionCtx};

/// Most string literals of one statement checked one by one ([`SecretGuard::scrub_sql`]); the
/// whole statement is redacted as text afterwards whatever their number.
pub const MAX_SECRET_CANDIDATES: usize = 64;

/// Whether some enabled account of the decoy persona accepts `service` (else every login
/// fails).
pub fn any_account_for(ctx: &DecoyContext<'_>, service: &str) -> bool {
    ctx.persona.persona.accounts.iter().any(|a| {
        !a.disabled
            && a.services
                .iter()
                .any(|s| s == "*" || s.eq_ignore_ascii_case(service))
    })
}

/// The NTLM/SPNEGO exchange factory of the catalogue's NTLM persona `name`, deciding with
/// `auth`. `bindings` tells the exchanges the channel bindings of each connection (the
/// `tls-server-end-point` hash of the certificate a TLS connection was served, see
/// [`crate::shared::tls::ServiceTls::channel_bindings`]) for the persona's EPA check;
/// without it the check reports `not_checked`.
pub fn ntlm_factory(
    ctx: &DecoyContext<'_>,
    name: &str,
    auth: Arc<HoneyAuth>,
    bindings: Option<Arc<dyn rsh_proto_ntlm::ChannelBindingSource>>,
) -> Result<Arc<dyn TokenExchangeFactory>, String> {
    let persona = ctx.catalog.ntlm_persona(name).map_err(|e| e.to_string())?;
    let mut factory = rsh_proto_ntlm::NtlmFactory::new(
        persona,
        auth as Arc<dyn AuthPolicy>,
        ctx.shared.env.clone(),
    )
    .map_err(|e| format!("NTLM persona {name}: {e}"))?;
    if let Some(b) = bindings {
        factory = factory.with_channel_bindings(b);
    }
    Ok(Arc::new(factory))
}

/// The channel-binding source of a service's TLS, as [`ntlm_factory`] takes it.
pub fn tls_bindings(
    tls: Option<&crate::shared::tls::ServiceTls>,
) -> Option<Arc<dyn rsh_proto_ntlm::ChannelBindingSource>> {
    tls.map(|t| t.channel_bindings() as Arc<dyn rsh_proto_ntlm::ChannelBindingSource>)
}

/// The NTLM factory a descriptor names (`name`) for an engine persona that offers a token
/// exchange (`offered`: what it offers, as a sentence start such as "the engine persona
/// offers NTLM") or not (`None`; `absent` completes the warning "NTLM persona … is named but
/// …"). An offered exchange without a named persona is an error; a named persona the engine
/// does not use is a warning.
pub fn ntlm_factory_for(
    ctx: &DecoyContext<'_>,
    name: Option<&str>,
    offered: Option<String>,
    absent: &str,
    auth: Arc<HoneyAuth>,
    bindings: Option<Arc<dyn rsh_proto_ntlm::ChannelBindingSource>>,
    warnings: &mut Vec<String>,
) -> Result<Option<Arc<dyn TokenExchangeFactory>>, String> {
    match (name, offered) {
        (None, Some(offered)) => Err(format!(
            "{offered} but the service descriptor names no ntlm_persona"
        )),
        (None, None) => Ok(None),
        (Some(name), offered) => {
            if offered.is_none() {
                warnings.push(format!("NTLM persona {name} is named but {absent}"));
            }
            ntlm_factory(ctx, name, auth, bindings).map(Some)
        }
    }
}

/// The credential event of an attempt; `extra` goes to `rshoney.credential` as is. The secret
/// stays as captured (the ingest workers seal it); the emitter redacts a persona password.
pub fn credential_event(
    ctx: &SessionCtx,
    honey: &HoneyAuth,
    service: &str,
    credential: &CapturedCredential,
    decision: Option<&AuthDecision>,
    extra: Map<String, Value>,
) -> Event {
    let mut attempt = CredentialAttempt::from_captured(service, credential, decision);
    attempt.credential.honey_account = Some(honey.is_honey_credential(credential));
    attempt.credential.extra.extend(extra);
    ctx.emitter.event(Payload::Credential(attempt))
}

/// A user name given before an authentication was abandoned (no secret, no verdict).
pub fn aborted_credential(mechanism: &str, username: &str) -> CapturedCredential {
    CapturedCredential {
        mechanism: mechanism.to_ascii_lowercase(),
        username: Some(username.to_owned()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::None,
    }
}

/// Keeps the passwords of the decoy persona's accounts out of a service's events: a clear
/// secret, a string literal, a parameter or any text that holds the password of any account
/// (as a substring, enabled and disabled accounts alike) is redacted. Matching goes through
/// [`HoneyAuth`]; no password is read here.
#[derive(Clone)]
pub struct SecretGuard {
    auth: Arc<HoneyAuth>,
    service: String,
}

impl std::fmt::Debug for SecretGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretGuard")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

impl SecretGuard {
    /// A guard for `service` over the persona of `auth`.
    pub fn new(auth: Arc<HoneyAuth>, service: &str) -> Self {
        Self {
            auth,
            service: service.to_owned(),
        }
    }

    /// The policy.
    pub fn auth(&self) -> &Arc<HoneyAuth> {
        &self.auth
    }

    /// Whether `secret` is a clear secret holding one of the persona's passwords.
    pub fn reveals_password(&self, secret: &CapturedSecret) -> bool {
        match secret {
            CapturedSecret::Plaintext { password } => {
                self.auth.contains_password(password.as_bytes())
            }
            CapturedSecret::PlaintextBytes { password } => self.auth.contains_password(password),
            _ => false,
        }
    }

    /// Whether `text` holds one of the persona's passwords.
    pub fn reveals_text(&self, text: &str) -> bool {
        self.auth.contains_password(text.as_bytes())
    }

    /// `text` with every password replaced by [`REDACTED`].
    pub fn text(&self, text: &str) -> String {
        self.auth.redacted(text).into_owned()
    }

    /// `sql` with every string literal (byte range in `sql` and decoded value, from the
    /// engine's tokenizer) that holds an account's password replaced by `'[redacted]'`, and
    /// any password left elsewhere replaced by `[redacted]`; `None` when nothing was.
    pub fn scrub_sql(
        &self,
        sql: &str,
        literals: impl IntoIterator<Item = (std::ops::Range<usize>, String)>,
    ) -> Option<String> {
        let spans: Vec<std::ops::Range<usize>> = literals
            .into_iter()
            .take(MAX_SECRET_CANDIDATES)
            .filter(|(_, v)| self.reveals_text(v))
            .map(|(r, _)| r)
            .collect();
        let mut out = String::with_capacity(sql.len());
        let mut at = 0usize;
        for r in spans {
            if r.start < at
                || r.end > sql.len()
                || !sql.is_char_boundary(r.start)
                || !sql.is_char_boundary(r.end)
            {
                continue;
            }
            out.push_str(sql.get(at..r.start).unwrap_or_default());
            out.push('\'');
            out.push_str(REDACTED);
            out.push('\'');
            at = r.end;
        }
        out.push_str(sql.get(at..).unwrap_or_default());
        match self.auth.redact(&out) {
            Some(redacted) => Some(redacted),
            None if at > 0 => Some(out),
            None => None,
        }
    }

    /// The `rshoney.credential` event of an attempt.
    pub fn event(
        &self,
        ctx: &SessionCtx,
        cred: &CapturedCredential,
        decision: Option<&AuthDecision>,
    ) -> Event {
        self.event_with(ctx, cred, decision, Map::new())
    }

    /// The `rshoney.credential` event of an attempt with protocol details (`extra`). A
    /// password typed into another field (user, domain, workstation) is redacted there; a
    /// secret that holds one becomes `redacted`, with `secret_redacted: account_password`.
    pub fn event_with(
        &self,
        ctx: &SessionCtx,
        cred: &CapturedCredential,
        decision: Option<&AuthDecision>,
        extra: Map<String, Value>,
    ) -> Event {
        let scrub = |v: &Option<String>| v.as_deref().map(|t| self.text(t));
        let shown = CapturedCredential {
            mechanism: cred.mechanism.clone(),
            username: scrub(&cred.username),
            domain: scrub(&cred.domain),
            workstation: scrub(&cred.workstation),
            secret: cred.secret.clone(),
        };
        let mut attempt = CredentialAttempt::from_captured(&self.service, &shown, decision);
        attempt.credential.honey_account = Some(self.auth.is_honey_credential(cred));
        if self.reveals_password(&cred.secret) {
            // Reported, if not shown: it is cut where it was written like any other.
            ctx.emitter.reported().note(&cred.secret);
            attempt.credential.secret = Some(SecretField::Redacted);
            attempt.credential.extra.insert(
                "secret_redacted".into(),
                Value::String("account_password".into()),
            );
        }
        attempt.credential.extra.extend(extra);
        ctx.emitter.event(Payload::Credential(attempt))
    }
}
