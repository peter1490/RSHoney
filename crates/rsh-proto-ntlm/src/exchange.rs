//! `rsh_base::TokenExchange` adapters and the [`NtlmFactory`].
//!
//! [`TokenExchange::step`] is synchronous while [`AuthPolicy::check`] is asynchronous: the
//! adapters drive the policy future to completion on the calling thread (a minimal parking
//! executor). The policy future must therefore not depend on being polled by the calling
//! runtime thread itself — an in-memory honey-account table, which resolves immediately, is
//! the intended case. Engines that need a truly asynchronous decision use
//! [`crate::NtlmServer`] directly and call `check` themselves.

use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use rsh_base::{
    AuthDecision, AuthPolicy, ConnInfo, Env, Mechanism, SecurityContext, TokenExchange,
    TokenExchangeFactory, TokenStep,
};

use crate::checks::ChannelBindingSource;
use crate::error::{NtlmError, PersonaError};
use crate::events::{NtlmEvent, NtlmObserver, Verification};
use crate::krb::{is_kerberos_oid, is_kerberos_token, parse_kerberos_token};
use crate::messages::{AnomalyKind, is_ntlmssp};
use crate::negoex::{NegoExToken, is_negoex_token, parse_negoex};
use crate::persona::{MechListMicPolicy, NtlmPersona};
use crate::server::{AuthOutcome, NtlmServer, ServerStep};
use crate::session::{Protection, Role, SessionSecurity};
use crate::spnego::{
    NegState, NegTokenResp, NegotiationToken, Oid, encode_neg_token_resp, neg_token_init2_hint,
    oids, parse_token,
};
use crate::verify::SessionKeys;

struct ThreadWaker(Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs `fut` to completion on the current thread.
pub(crate) fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => thread::park(),
        }
    }
}

/// Starts NTLM and SPNEGO exchanges for one decoy.
#[derive(Clone)]
pub struct NtlmFactory {
    persona: Arc<NtlmPersona>,
    policy: Arc<dyn AuthPolicy>,
    env: Arc<dyn Env>,
    observer: Option<Arc<dyn NtlmObserver>>,
    channel_bindings: Option<Arc<dyn ChannelBindingSource>>,
}

impl std::fmt::Debug for NtlmFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NtlmFactory").finish_non_exhaustive()
    }
}

impl NtlmFactory {
    /// Validates the persona and builds the factory.
    pub fn new(
        persona: Arc<NtlmPersona>,
        policy: Arc<dyn AuthPolicy>,
        env: Arc<dyn Env>,
    ) -> Result<Self, PersonaError> {
        persona.validate()?;
        Ok(Self {
            persona,
            policy,
            env,
            observer: None,
            channel_bindings: None,
        })
    }

    /// Sends every exchange's events to `observer`.
    pub fn with_observer(mut self, observer: Arc<dyn NtlmObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Supplies the expected channel bindings of each connection, for the persona's
    /// channel-binding (EPA) check. Without a source the check reports `not_checked`.
    pub fn with_channel_bindings(mut self, source: Arc<dyn ChannelBindingSource>) -> Self {
        self.channel_bindings = Some(source);
        self
    }

    fn server(&self, service: &str, conn: &ConnInfo, connectionless: bool) -> NtlmServer {
        let persona = Arc::clone(&self.persona);
        let env = Arc::clone(&self.env);
        let server = if connectionless {
            NtlmServer::new_connectionless(persona, env)
        } else {
            NtlmServer::new(persona, env)
        };
        let bindings = self
            .channel_bindings
            .as_ref()
            .and_then(|s| s.channel_bindings(conn, service));
        server.with_channel_bindings(bindings)
    }

    /// The persona in use.
    pub fn persona(&self) -> &NtlmPersona {
        &self.persona
    }

    /// The server-initiated SPNEGO NegTokenInit2 (SMB NEGOTIATE response security buffer).
    pub fn negotiate_hint(&self) -> Result<Vec<u8>, NtlmError> {
        neg_token_init2_hint(&self.persona.spnego)
    }

    fn shared(&self, service: &str, conn: &ConnInfo) -> Shared {
        Shared {
            persona: Arc::clone(&self.persona),
            policy: Arc::clone(&self.policy),
            observer: self.observer.clone(),
            service: service.to_owned(),
            conn: conn.clone(),
        }
    }

    /// A raw NTLMSSP exchange (concrete type).
    pub fn start_ntlm(&self, service: &str, conn: &ConnInfo) -> NtlmExchange {
        NtlmExchange {
            server: self.server(service, conn, false),
            shared: self.shared(service, conn),
            keys: None,
            handed_over: false,
        }
    }

    /// A connectionless (datagram) NTLMSSP exchange: the first `step(&[])` returns the
    /// server-initiated CHALLENGE (persona `connectionless`), the second token is the
    /// AUTHENTICATE. Fails on the first step when the persona has no `connectionless`
    /// section.
    pub fn start_connectionless(&self, service: &str, conn: &ConnInfo) -> NtlmExchange {
        NtlmExchange {
            server: self.server(service, conn, true),
            shared: self.shared(service, conn),
            keys: None,
            handed_over: false,
        }
    }

    /// A SPNEGO (`Negotiate`) exchange (concrete type).
    pub fn start_spnego(&self, service: &str, conn: &ConnInfo) -> SpnegoExchange {
        SpnegoExchange {
            server: self.server(service, conn, false),
            shared: self.shared(service, conn),
            state: SpState::Initial,
            first_resp_sent: false,
            first_resp_bare: false,
            keys: None,
            mics: (0, 0),
            handed_over: false,
        }
    }
}

impl TokenExchangeFactory for NtlmFactory {
    fn start(
        &self,
        mechanism: Mechanism,
        service: &str,
        conn: &ConnInfo,
    ) -> Box<dyn TokenExchange> {
        match mechanism {
            Mechanism::Ntlm => Box::new(self.start_ntlm(service, conn)),
            Mechanism::Spnego => Box::new(self.start_spnego(service, conn)),
            Mechanism::Other(name) => Box::new(UnsupportedExchange {
                name,
                shared: self.shared(service, conn),
            }),
        }
    }
}

struct Shared {
    persona: Arc<NtlmPersona>,
    policy: Arc<dyn AuthPolicy>,
    observer: Option<Arc<dyn NtlmObserver>>,
    service: String,
    conn: ConnInfo,
}

impl Shared {
    fn emit(&self, events: Vec<NtlmEvent>) {
        if let Some(o) = &self.observer {
            for e in &events {
                o.on_event(&self.conn, &self.service, e);
            }
        }
    }

    /// The persona's verdict. A failed honey-account verification is a rejection without
    /// consulting the policy.
    fn decide(&self, outcome: &AuthOutcome) -> AuthDecision {
        match outcome.verification {
            Verification::Failed { .. } => AuthDecision::Reject,
            _ => block_on(
                self.policy
                    .check(&self.conn, &self.service, &outcome.credential),
            ),
        }
    }
}

fn session_key_for(decision: &AuthDecision, keys: Option<&SessionKeys>) -> Option<Vec<u8>> {
    match decision {
        AuthDecision::Accept { .. } => keys.map(|k| k.exported_session_key.to_vec()),
        AuthDecision::Reject => None,
    }
}

/// Raw NTLMSSP exchange (`Mechanism::Ntlm`).
pub struct NtlmExchange {
    server: NtlmServer,
    shared: Shared,
    keys: Option<SessionKeys>,
    /// The security context has been given out.
    handed_over: bool,
}

impl NtlmExchange {
    /// Session keys and flags of an accepted honey-account authentication.
    pub fn session_keys(&self) -> Option<&SessionKeys> {
        self.keys.as_ref()
    }
}

impl TokenExchange for NtlmExchange {
    fn security_context(&mut self) -> Option<Box<dyn SecurityContext>> {
        if self.handed_over {
            return None;
        }
        let session = self.keys.as_ref()?.session_security(Role::Server);
        let context = Protection::negotiated(session)?;
        self.handed_over = true;
        Some(Box::new(context))
    }

    fn step(&mut self, client_token: &[u8]) -> TokenStep {
        let r = self
            .server
            .step(client_token, &*self.shared.policy, &self.shared.service);
        self.shared.emit(self.server.take_events());
        match r {
            ServerStep::Challenge(c) => TokenStep::Continue(c),
            ServerStep::Authenticated(o) => {
                let decision = self.shared.decide(&o);
                let session_key = session_key_for(&decision, o.keys.as_ref());
                if session_key.is_some() {
                    self.keys = o.keys.clone();
                }
                TokenStep::Complete {
                    output: None,
                    credential: o.credential,
                    decision,
                    session_key,
                }
            }
            ServerStep::Failed(e) => TokenStep::Failed {
                output: None,
                reason: e.to_string(),
            },
        }
    }
}

#[derive(Debug)]
enum SpState {
    Initial,
    Raw,
    Wrapped { mech_types_raw: Vec<u8> },
    Done,
}

/// SPNEGO exchange (`Mechanism::Spnego`) wrapping NTLMSSP, with raw-NTLM passthrough.
///
/// An empty first token returns the server-initiated NegTokenInit2 without consuming the
/// exchange, so an SMB engine can obtain its NEGOTIATE security buffer from the same object.
pub struct SpnegoExchange {
    server: NtlmServer,
    shared: Shared,
    state: SpState,
    first_resp_sent: bool,
    /// The first reply went without a `responseToken`.
    first_resp_bare: bool,
    keys: Option<SessionKeys>,
    /// mechListMICs sent and verified.
    mics: (u32, u32),
    /// The security context has been given out.
    handed_over: bool,
}

impl SpnegoExchange {
    /// Session keys and flags of an accepted honey-account authentication.
    pub fn session_keys(&self) -> Option<&SessionKeys> {
        self.keys.as_ref()
    }

    /// Signing and sealing state for what follows an accepted exchange: the RC4 streams
    /// start again and the sequence numbers continue after the mechListMICs (see
    /// [`SessionSecurity::after`]). A `SessionSecurity` built from [`Self::session_keys`]
    /// starts at zero and does not match a peer that exchanged MICs.
    pub fn session_security(&self) -> Option<SessionSecurity> {
        let (sent, received) = self.mics;
        Some(
            self.keys
                .as_ref()?
                .session_security(Role::Server)
                .after(sent, received),
        )
    }

    fn ntlmssp_oid() -> Oid {
        Oid::from_dotted(oids::NTLMSSP).unwrap_or(Oid(Vec::new()))
    }

    fn reject_output(&self) -> Option<Vec<u8>> {
        self.shared.persona.spnego.reject_token.then(|| {
            encode_neg_token_resp(&NegTokenResp {
                neg_state: Some(NegState::Reject.value()),
                ..NegTokenResp::default()
            })
        })
    }

    fn fail(&mut self, reason: String, wrapped: bool) -> TokenStep {
        self.state = SpState::Done;
        self.shared.emit(self.server.take_events());
        TokenStep::Failed {
            output: if wrapped { self.reject_output() } else { None },
            reason,
        }
    }

    fn resp(&mut self, state: NegState, token: Option<Vec<u8>>) -> Vec<u8> {
        let spnego = &self.shared.persona.spnego;
        // A first reply without a token named the mechanism; some products name it again
        // with the CHALLENGE.
        let again = spnego.repeat_supported_mech && self.first_resp_bare && token.is_some();
        let supported_mech = ((!self.first_resp_sent && spnego.supported_mech_in_first_response)
            || again)
            .then(Self::ntlmssp_oid);
        self.first_resp_bare = !self.first_resp_sent && token.is_none();
        self.first_resp_sent = true;
        encode_neg_token_resp(&NegTokenResp {
            neg_state: Some(state.value()),
            supported_mech,
            response_token: token,
            mech_list_mic: None,
        })
    }

    fn step_initial(&mut self, token: &[u8]) -> TokenStep {
        if token.is_empty() {
            return match neg_token_init2_hint(&self.shared.persona.spnego) {
                Ok(h) => TokenStep::Continue(h),
                Err(e) => self.fail(e.to_string(), false),
            };
        }
        if is_ntlmssp(token) {
            if !self.shared.persona.spnego.raw_ntlm_passthrough {
                return self.fail("raw NTLMSSP on a Negotiate exchange".into(), false);
            }
            self.state = SpState::Raw;
            return self.step_raw(token);
        }
        if is_negoex_token(token) {
            self.report_negoex(token, "NegoEx token on a Negotiate exchange");
            return self.fail(NtlmError::NoAcceptableMechanism.to_string(), true);
        }
        if is_kerberos_token(token) {
            self.report_kerberos(token, "Kerberos token on a Negotiate exchange");
            return self.fail(NtlmError::NoAcceptableMechanism.to_string(), true);
        }
        let mut anomalies = Vec::new();
        let parsed = parse_token(
            token,
            self.shared.persona.limits.max_mech_types,
            &mut anomalies,
        );
        for a in anomalies {
            self.server.anomaly(a.kind, a.detail);
        }
        let init = match parsed {
            Ok(NegotiationToken::Init(i)) => i,
            Ok(NegotiationToken::Resp(_)) => {
                self.server
                    .anomaly(AnomalyKind::OutOfSequence, "NegTokenResp as first token");
                return self.fail("NegTokenResp before NegTokenInit".into(), true);
            }
            Err(e) => {
                self.server
                    .anomaly(AnomalyKind::MalformedSpnego, e.to_string());
                return self.fail(e.to_string(), true);
            }
        };
        self.server.push_event(NtlmEvent::SpnegoInit {
            token: init.clone(),
            raw: token.to_vec(),
        });
        let ntlm = Self::ntlmssp_oid();
        // What an optimistic token for another mechanism says, whatever happens next.
        if let Some(t) = &init.mech_token
            && init.mech_types.first() != Some(&ntlm)
        {
            if is_negoex_token(t) {
                self.report_negoex(t, "optimistic NegoEx token in NegTokenInit");
            } else if init.mech_types.first().is_some_and(is_kerberos_oid) || is_kerberos_token(t) {
                self.report_kerberos(t, "optimistic Kerberos token in NegTokenInit");
            }
        }
        let Some(idx) = init.mech_types.iter().position(|m| *m == ntlm) else {
            self.server.anomaly(
                AnomalyKind::NoAcceptableMechanism,
                "NTLMSSP not among the offered mechanisms",
            );
            return self.fail(NtlmError::NoAcceptableMechanism.to_string(), true);
        };
        self.state = SpState::Wrapped {
            mech_types_raw: init.mech_types_raw.clone(),
        };
        match (idx, init.mech_token) {
            (0, Some(t)) => self.step_inner(&t, None),
            (_, opt) => {
                if opt.is_some() {
                    self.server.anomaly(
                        AnomalyKind::OptimisticTokenIgnored,
                        "optimistic token for a mechanism other than NTLMSSP",
                    );
                }
                let spnego = &self.shared.persona.spnego;
                let state = spnego
                    .preferred_without_token_state
                    .filter(|_| idx == 0)
                    .unwrap_or(spnego.non_preferred_state);
                let out = self.resp(state, None);
                self.shared.emit(self.server.take_events());
                TokenStep::Continue(out)
            }
        }
    }

    /// Decodes a Kerberos token and reports it (event and anomaly). Never accepts it.
    fn report_kerberos(&mut self, token: &[u8], context: &str) {
        match parse_kerberos_token(token, &self.shared.persona.limits) {
            Ok(k) => {
                let detail = format!(
                    "{context}: realm {:?}, service {:?}, etype {:?}",
                    k.realm().unwrap_or_default(),
                    k.service_name().unwrap_or_default(),
                    k.ticket_etype()
                );
                self.server.anomaly(AnomalyKind::KerberosOffered, detail);
                self.server.push_event(NtlmEvent::KerberosToken {
                    token: k,
                    raw: token.to_vec(),
                });
            }
            Err(e) => self
                .server
                .anomaly(AnomalyKind::KerberosOffered, format!("{context}: {e}")),
        }
    }

    fn step_raw(&mut self, token: &[u8]) -> TokenStep {
        let r = self
            .server
            .step(token, &*self.shared.policy, &self.shared.service);
        self.shared.emit(self.server.take_events());
        match r {
            ServerStep::Challenge(c) => TokenStep::Continue(c),
            ServerStep::Authenticated(o) => {
                self.state = SpState::Done;
                let decision = self.shared.decide(&o);
                let session_key = session_key_for(&decision, o.keys.as_ref());
                if session_key.is_some() {
                    self.keys = o.keys.clone();
                }
                TokenStep::Complete {
                    output: None,
                    credential: o.credential,
                    decision,
                    session_key,
                }
            }
            ServerStep::Failed(e) => self.fail(e.to_string(), false),
        }
    }

    fn step_wrapped(&mut self, token: &[u8]) -> TokenStep {
        let mut anomalies = Vec::new();
        let parsed = parse_token(
            token,
            self.shared.persona.limits.max_mech_types,
            &mut anomalies,
        );
        for a in anomalies {
            self.server.anomaly(a.kind, a.detail);
        }
        let resp = match parsed {
            Ok(NegotiationToken::Resp(r)) => r,
            Ok(NegotiationToken::Init(_)) => {
                self.server
                    .anomaly(AnomalyKind::OutOfSequence, "second NegTokenInit");
                return self.fail("NegTokenInit in the middle of an exchange".into(), true);
            }
            Err(e) => {
                self.server
                    .anomaly(AnomalyKind::MalformedSpnego, e.to_string());
                return self.fail(e.to_string(), true);
            }
        };
        self.server.push_event(NtlmEvent::SpnegoResp {
            token: resp.clone(),
        });
        let Some(inner) = resp.response_token.clone() else {
            return self.fail("NegTokenResp without responseToken".into(), true);
        };
        self.step_inner(&inner, resp.mech_list_mic)
    }

    /// Decodes a NegoEx token and reports it (event and anomaly). Never accepts it.
    fn report_negoex(&mut self, token: &[u8], context: &str) {
        if let Some(n) = parse_negoex(token, &self.shared.persona.limits) {
            self.server
                .anomaly(AnomalyKind::NegoExOffered, negoex_detail(&n, context));
            self.server.push_event(NtlmEvent::NegoEx {
                token: n,
                raw: token.to_vec(),
            });
        }
    }

    fn step_inner(&mut self, inner: &[u8], client_mic: Option<Vec<u8>>) -> TokenStep {
        if is_negoex_token(inner) {
            self.report_negoex(inner, "NegoEx token in a NegTokenResp");
            return self.fail(NtlmError::NoAcceptableMechanism.to_string(), true);
        }
        let r = self
            .server
            .step(inner, &*self.shared.policy, &self.shared.service);
        match r {
            ServerStep::Challenge(c) => {
                let out = self.resp(NegState::AcceptIncomplete, Some(c));
                self.shared.emit(self.server.take_events());
                TokenStep::Continue(out)
            }
            ServerStep::Authenticated(o) => self.finish(*o, client_mic),
            ServerStep::Failed(e) => self.fail(e.to_string(), true),
        }
    }

    fn finish(&mut self, o: AuthOutcome, client_mic: Option<Vec<u8>>) -> TokenStep {
        let mech_types_raw = match std::mem::replace(&mut self.state, SpState::Done) {
            SpState::Wrapped { mech_types_raw } => mech_types_raw,
            _ => Vec::new(),
        };
        let mut server_mic = None;
        let mut mic_ok = true;
        if let Some(keys) = &o.keys {
            let mut sec = keys.session_security(Role::Server);
            if let Some(mic) = &client_mic
                && sec.verify(&mech_types_raw, mic).is_err()
            {
                mic_ok = false;
                self.server
                    .anomaly(AnomalyKind::MechListMicInvalid, "client mechListMIC");
            }
            let send = match self.shared.persona.spnego.mech_list_mic {
                MechListMicPolicy::IfClientSent => {
                    client_mic.is_some() || o.message.mic_announced()
                }
                MechListMicPolicy::Always => true,
                MechListMicPolicy::Never => false,
            };
            if send {
                server_mic = Some(sec.sign(&mech_types_raw).to_vec());
            }
        }
        self.shared.emit(self.server.take_events());
        let decision = if mic_ok {
            self.shared.decide(&o)
        } else {
            AuthDecision::Reject
        };
        let session_key = session_key_for(&decision, o.keys.as_ref());
        let output = match decision {
            AuthDecision::Accept { .. } => {
                if session_key.is_some() {
                    self.keys = o.keys.clone();
                    // Both checked above: a wrong client MIC never gets here.
                    self.mics = (
                        u32::from(server_mic.is_some()),
                        u32::from(client_mic.is_some()),
                    );
                }
                Some(encode_neg_token_resp(&NegTokenResp {
                    neg_state: Some(NegState::AcceptCompleted.value()),
                    supported_mech: None,
                    response_token: None,
                    mech_list_mic: if session_key.is_some() {
                        server_mic
                    } else {
                        None
                    },
                }))
            }
            AuthDecision::Reject => self.reject_output(),
        };
        TokenStep::Complete {
            output,
            credential: o.credential,
            decision,
            session_key,
        }
    }
}

impl TokenExchange for SpnegoExchange {
    fn security_context(&mut self) -> Option<Box<dyn SecurityContext>> {
        if self.handed_over {
            return None;
        }
        let context = Protection::negotiated(self.session_security()?)?;
        self.handed_over = true;
        Some(Box::new(context))
    }

    fn step(&mut self, client_token: &[u8]) -> TokenStep {
        if client_token.len() > self.shared.persona.limits.max_token_len {
            self.server.anomaly(
                AnomalyKind::TokenTooLarge,
                format!("{} bytes", client_token.len()),
            );
            let wrapped = !matches!(self.state, SpState::Raw);
            return self.fail("token too large".into(), wrapped);
        }
        match self.state {
            SpState::Initial => self.step_initial(client_token),
            SpState::Raw => self.step_raw(client_token),
            SpState::Wrapped { .. } => self.step_wrapped(client_token),
            SpState::Done => TokenStep::Failed {
                output: None,
                reason: NtlmError::Finished.to_string(),
            },
        }
    }
}

fn negoex_detail(token: &NegoExToken, context: &str) -> String {
    let cut = token.messages.iter().any(|m| m.truncated) || !token.complete;
    format!(
        "{context}: {} message(s), schemes {:?}{}",
        token.messages.len(),
        token.auth_schemes().collect::<Vec<_>>(),
        if cut { " (not all of it decoded)" } else { "" }
    )
}

/// Exchange for a mechanism this crate does not implement: fails on the first token. A
/// Kerberos token is decoded and reported first.
struct UnsupportedExchange {
    name: String,
    shared: Shared,
}

impl TokenExchange for UnsupportedExchange {
    fn step(&mut self, client_token: &[u8]) -> TokenStep {
        if client_token.len() <= self.shared.persona.limits.max_token_len
            && let Some(token) = parse_negoex(client_token, &self.shared.persona.limits)
        {
            self.shared.emit(vec![NtlmEvent::NegoEx {
                token,
                raw: client_token.to_vec(),
            }]);
        }
        if client_token.len() <= self.shared.persona.limits.max_token_len
            && is_kerberos_token(client_token)
            && let Ok(token) = parse_kerberos_token(client_token, &self.shared.persona.limits)
        {
            self.shared.emit(vec![NtlmEvent::KerberosToken {
                token,
                raw: client_token.to_vec(),
            }]);
        }
        TokenStep::Failed {
            output: None,
            reason: NtlmError::UnsupportedMechanism(self.name.clone()).to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_on_ready_and_pending() {
        assert_eq!(block_on(async { 7 }), 7);
        // A future that wakes itself once before completing.
        struct Twice(bool);
        impl Future for Twice {
            type Output = u8;
            fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u8> {
                if self.0 {
                    Poll::Ready(1)
                } else {
                    self.0 = true;
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }
        assert_eq!(block_on(Twice(false)), 1);
    }
}
