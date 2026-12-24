//! The raw NTLMSSP acceptor state machine: NEGOTIATE → CHALLENGE → AUTHENTICATE.
//!
//! [`NtlmServer`] is synchronous and does not decide: it returns the captured credential,
//! the honey-account verification result and the session keys, and leaves the
//! [`rsh_base::AuthPolicy::check`] call to its caller. Engines that need an `async` decision
//! or the session keys and flags (RDP CredSSP sealing) use it directly; the others use the
//! [`rsh_base::TokenExchange`] adapters of [`crate::exchange`].

use std::sync::Arc;

use rsh_base::{AuthPolicy, CapturedCredential, Env, random_array};

use crate::capture::captured_credential;
use crate::challenge::{BuiltChallenge, build_challenge, build_connectionless_challenge};
use crate::checks::{ChannelBindings, CheckResults, run_checks};
use crate::error::NtlmError;
use crate::events::{NtlmEvent, Verification};
use crate::flags::NegotiateFlags;
use crate::messages::{
    AUTHENTICATE_TYPE, Anomaly, AnomalyKind, AuthenticateMessage, NEGOTIATE_TYPE, message_type,
    parse_authenticate_with, parse_negotiate_with,
};
use crate::persona::{CheckAction, NtlmPersona};
use crate::strict;
use crate::verify::{
    ResponseScheme, SessionKeys, Transcript, VerifyFailure, classify, lm_looks_ess, verify_response,
};

/// Upper bound on buffered events between two drains.
const MAX_BUFFERED_EVENTS: usize = 64;

/// Result of one [`NtlmServer::step`].
#[derive(Clone, Debug)]
pub enum ServerStep {
    /// Send this CHALLENGE to the client.
    Challenge(Vec<u8>),
    /// The client authenticated; the caller asks the policy for a decision.
    Authenticated(Box<AuthOutcome>),
    /// The token was malformed or out of sequence; the exchange is over.
    Failed(NtlmError),
}

/// Everything learnt from an AUTHENTICATE message.
#[derive(Clone, Debug)]
pub struct AuthOutcome {
    /// What the attacker presented.
    pub credential: CapturedCredential,
    pub scheme: ResponseScheme,
    /// Result of the honey-account check.
    pub verification: Verification,
    /// Session keys, when the response verified against a honey account's password.
    pub keys: Option<SessionKeys>,
    /// The decoded message.
    pub message: AuthenticateMessage,
    /// Timestamp, channel-binding and single-host check results.
    pub checks: CheckResults,
}

#[derive(Debug)]
enum State {
    /// Connectionless mode, before the server-initiated CHALLENGE.
    ConnectionlessStart,
    AwaitNegotiate,
    AwaitAuthenticate(Box<Pending>),
    Done,
}

#[derive(Debug)]
struct Pending {
    negotiate_raw: Vec<u8>,
    challenge: BuiltChallenge,
}

/// Server side of one raw NTLMSSP authentication.
pub struct NtlmServer {
    persona: Arc<NtlmPersona>,
    env: Arc<dyn Env>,
    state: State,
    legs: usize,
    events: Vec<NtlmEvent>,
    channel_bindings: Option<ChannelBindings>,
}

impl std::fmt::Debug for NtlmServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NtlmServer")
            .field("state", &self.state)
            .field("legs", &self.legs)
            .finish_non_exhaustive()
    }
}

impl NtlmServer {
    /// A new acceptor. The persona should have passed [`NtlmPersona::validate`].
    pub fn new(persona: Arc<NtlmPersona>, env: Arc<dyn Env>) -> Self {
        Self {
            persona,
            env,
            state: State::AwaitNegotiate,
            legs: 0,
            events: Vec::new(),
            channel_bindings: None,
        }
    }

    /// A connectionless (datagram) acceptor (MS-NLMP 3.2.5.2): the first [`Self::step`],
    /// with an empty token, returns the server-initiated CHALLENGE built from the persona's
    /// `connectionless` section; the next token is the AUTHENTICATE. The MIC then covers
    /// CHALLENGE ‖ AUTHENTICATE.
    pub fn new_connectionless(persona: Arc<NtlmPersona>, env: Arc<dyn Env>) -> Self {
        let mut s = Self::new(persona, env);
        s.state = State::ConnectionlessStart;
        s
    }

    /// The expected channel bindings of the connection, for the persona's channel-binding
    /// check. Without them the check reports `not_checked` and never rejects.
    pub fn set_channel_bindings(&mut self, bindings: Option<ChannelBindings>) {
        self.channel_bindings = bindings;
    }

    /// Builder form of [`Self::set_channel_bindings`].
    pub fn with_channel_bindings(mut self, bindings: Option<ChannelBindings>) -> Self {
        self.channel_bindings = bindings;
        self
    }

    /// True once the exchange has finished (successfully or not).
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Events produced since the last call.
    pub fn take_events(&mut self) -> Vec<NtlmEvent> {
        std::mem::take(&mut self.events)
    }

    pub(crate) fn push_event(&mut self, e: NtlmEvent) {
        if self.events.len() < MAX_BUFFERED_EVENTS {
            self.events.push(e);
        }
    }

    pub(crate) fn anomaly(&mut self, kind: AnomalyKind, detail: impl Into<String>) {
        let anomaly = Anomaly::new(kind, detail);
        tracing::debug!(kind = ?anomaly.kind, detail = %anomaly.detail, "ntlm anomaly");
        self.push_event(NtlmEvent::Anomaly { anomaly });
    }

    fn fail(&mut self, e: NtlmError) -> ServerStep {
        self.state = State::Done;
        ServerStep::Failed(e)
    }

    /// Feeds one raw NTLMSSP token. `policy.known_password(service, ..)` is consulted for
    /// honey accounts; `policy.check` is **not** called.
    pub fn step(&mut self, token: &[u8], policy: &dyn AuthPolicy, service: &str) -> ServerStep {
        if matches!(self.state, State::Done) {
            return ServerStep::Failed(NtlmError::Finished);
        }
        self.legs = self.legs.saturating_add(1);
        let limits = self.persona.limits;
        if self.legs > limits.max_legs {
            self.anomaly(AnomalyKind::TooManyLegs, format!("{} legs", self.legs));
            return self.fail(NtlmError::TooManyLegs);
        }
        if token.len() > limits.max_token_len {
            self.anomaly(AnomalyKind::TokenTooLarge, format!("{} bytes", token.len()));
            return self.fail(NtlmError::TooLarge {
                len: token.len(),
                limit: limits.max_token_len,
            });
        }
        if token.is_empty() && matches!(self.state, State::ConnectionlessStart) {
            return self.on_connectionless_start();
        }
        match message_type(token) {
            None => self.fail(NtlmError::BadSignature),
            Some(NEGOTIATE_TYPE) => self.on_negotiate(token),
            Some(AUTHENTICATE_TYPE) => {
                let state = std::mem::replace(&mut self.state, State::Done);
                match state {
                    State::AwaitAuthenticate(p) => self.on_authenticate(token, &p, policy, service),
                    _ => {
                        self.anomaly(AnomalyKind::OutOfSequence, "AUTHENTICATE before CHALLENGE");
                        self.fail(NtlmError::OutOfSequence(
                            "AUTHENTICATE before CHALLENGE".into(),
                        ))
                    }
                }
            }
            Some(other) => {
                self.anomaly(
                    AnomalyKind::UnexpectedMessage,
                    format!("NTLMSSP message type {other} from a client"),
                );
                self.fail(NtlmError::WrongMessageType {
                    expected: NEGOTIATE_TYPE,
                    got: other,
                })
            }
        }
    }

    /// Ends the exchange on an AUTHENTICATE the persona turns away; the message itself is
    /// still reported.
    fn refuse(
        &mut self,
        msg: AuthenticateMessage,
        scheme: ResponseScheme,
        why: &'static str,
    ) -> ServerStep {
        self.push_event(NtlmEvent::Authenticate {
            message: Box::new(msg),
            scheme,
        });
        self.fail(NtlmError::Refused(why))
    }

    fn on_connectionless_start(&mut self) -> ServerStep {
        let server_challenge: [u8; 8] = random_array(&*self.env);
        let built =
            match build_connectionless_challenge(&self.persona, server_challenge, self.env.now()) {
                Ok(b) => b,
                Err(e) => return self.fail(e),
            };
        self.push_event(NtlmEvent::ConnectionlessChallenge {
            flags: built.flags,
            server_challenge,
        });
        self.push_event(NtlmEvent::ChallengeSent {
            flags: built.flags,
            server_challenge,
        });
        let bytes = built.bytes.clone();
        self.state = State::AwaitAuthenticate(Box::new(Pending {
            negotiate_raw: Vec::new(),
            challenge: built,
        }));
        ServerStep::Challenge(bytes)
    }

    fn on_negotiate(&mut self, token: &[u8]) -> ServerStep {
        match self.state {
            State::AwaitAuthenticate(_) => {
                self.anomaly(AnomalyKind::Renegotiate, "second NEGOTIATE in one exchange");
                if self.persona.strictness.second_negotiate == CheckAction::Reject {
                    return self.fail(NtlmError::Refused("second NEGOTIATE"));
                }
            }
            State::ConnectionlessStart => {
                self.anomaly(
                    AnomalyKind::UnexpectedMessage,
                    "NEGOTIATE on a connectionless exchange",
                );
            }
            _ => {}
        }
        let msg = match parse_negotiate_with(token, &self.persona.oem_code_page) {
            Ok(m) => m,
            Err(e) => return self.fail(e),
        };
        for a in &msg.anomalies {
            self.push_event(NtlmEvent::Anomaly { anomaly: a.clone() });
        }
        let client_flags = msg.flags;
        self.push_event(NtlmEvent::Negotiate {
            message: msg,
            raw: token.to_vec(),
        });
        let server_challenge: [u8; 8] = random_array(&*self.env);
        let built = match build_challenge(
            &self.persona,
            client_flags,
            server_challenge,
            self.env.now(),
        ) {
            Ok(b) => b,
            Err(e) => return self.fail(e),
        };
        self.push_event(NtlmEvent::ChallengeSent {
            flags: built.flags,
            server_challenge,
        });
        let bytes = built.bytes.clone();
        self.state = State::AwaitAuthenticate(Box::new(Pending {
            negotiate_raw: token.to_vec(),
            challenge: built,
        }));
        ServerStep::Challenge(bytes)
    }

    fn on_authenticate(
        &mut self,
        token: &[u8],
        pending: &Pending,
        policy: &dyn AuthPolicy,
        service: &str,
    ) -> ServerStep {
        let chal = pending.challenge.server_challenge;
        let msg = match parse_authenticate_with(
            token,
            pending.challenge.flags,
            &self.persona.limits,
            &self.persona.oem_code_page,
        ) {
            Ok(m) => m,
            Err(e) => return self.fail(e),
        };
        for a in &msg.anomalies {
            self.push_event(NtlmEvent::Anomaly { anomaly: a.clone() });
        }
        let scheme = classify(&msg);
        let strictness = self.persona.strictness;
        if let Some(why) = strict::refusal(&strictness, &msg, &pending.challenge.target_info) {
            return self.refuse(msg, scheme, why);
        }
        if matches!(scheme, ResponseScheme::NtlmV1 | ResponseScheme::NtlmV1Ess)
            && msg.lm_response.len() == 24
            && (scheme == ResponseScheme::NtlmV1Ess) != lm_looks_ess(&msg.lm_response)
        {
            self.anomaly(
                AnomalyKind::InconsistentEss,
                "ESS flag and LM response shape disagree",
            );
        }
        if msg
            .effective_flags
            .contains(NegotiateFlags::NEGOTIATE_KEY_EXCH)
            && !msg.encrypted_random_session_key.is_empty()
            && msg.encrypted_random_session_key.len() != 16
        {
            self.anomaly(
                AnomalyKind::BadEncryptedSessionKey,
                format!(
                    "{}-byte encrypted session key",
                    msg.encrypted_random_session_key.len()
                ),
            );
        }
        let credential = captured_credential(&msg, scheme, &chal);
        let checks = run_checks(
            &self.persona.checks,
            &msg,
            scheme,
            self.env.now(),
            self.channel_bindings.as_ref(),
        );

        let mut keys = None;
        let verification = if scheme == ResponseScheme::Anonymous {
            Verification::Anonymous
        } else if let Some(reason) = checks.failure {
            Verification::Failed { reason }
        } else if msg.user.is_empty() {
            Verification::UnknownAccount
        } else {
            let domain = (!msg.domain.is_empty()).then_some(msg.domain.text.as_str());
            match policy.known_password(service, &msg.user.text, domain) {
                None => Verification::UnknownAccount,
                Some(_)
                    if strictness.ntlmv1_known_account == CheckAction::Reject
                        && matches!(
                            scheme,
                            ResponseScheme::NtlmV1 | ResponseScheme::NtlmV1Ess | ResponseScheme::Lm
                        ) =>
                {
                    Verification::Failed {
                        reason: VerifyFailure::SchemeRefused,
                    }
                }
                Some(password) => {
                    let transcript = Transcript {
                        negotiate: &pending.negotiate_raw,
                        challenge: &pending.challenge.bytes,
                        authenticate: token,
                    };
                    match verify_response(&password, &msg, &chal, Some(&transcript)) {
                        Ok((k, mic)) => {
                            keys = Some(k);
                            Verification::Verified { mic }
                        }
                        Err(reason) => Verification::Failed { reason },
                    }
                }
            }
        };
        // The key is looked at once the logon is otherwise decided: a wrong password is
        // answered as such.
        if strictness.session_key_length == CheckAction::Reject
            && strict::wrong_session_key_length(&msg, pending.challenge.flags)
            && !matches!(
                verification,
                Verification::Failed { reason } if reason != VerifyFailure::BadEncryptedSessionKey
            )
        {
            return self.refuse(msg, scheme, "encrypted session key length");
        }
        self.push_event(NtlmEvent::Authenticate {
            message: Box::new(msg.clone()),
            scheme,
        });
        for a in &checks.anomalies {
            self.push_event(NtlmEvent::Anomaly { anomaly: a.clone() });
        }
        if let Some(report) = checks.timestamp {
            self.push_event(NtlmEvent::ClientTimestamp { report });
        }
        if let Some(report) = &checks.channel_binding {
            self.push_event(NtlmEvent::ChannelBinding {
                report: report.clone(),
            });
        }
        if let Some(report) = &checks.single_host {
            self.push_event(NtlmEvent::SingleHost {
                report: report.clone(),
            });
        }
        self.push_event(NtlmEvent::Verification { verification });
        self.state = State::Done;
        ServerStep::Authenticated(Box::new(AuthOutcome {
            credential,
            scheme,
            verification,
            keys,
            message: msg,
            checks,
        }))
    }
}
