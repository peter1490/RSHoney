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
use crate::challenge::{BuiltChallenge, build_challenge};
use crate::error::NtlmError;
use crate::events::{NtlmEvent, Verification};
use crate::flags::NegotiateFlags;
use crate::messages::{
    AUTHENTICATE_TYPE, Anomaly, AnomalyKind, AuthenticateMessage, NEGOTIATE_TYPE, message_type,
    parse_authenticate, parse_negotiate,
};
use crate::persona::NtlmPersona;
use crate::verify::{
    ResponseScheme, SessionKeys, Transcript, classify, lm_looks_ess, verify_response,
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
}

#[derive(Debug)]
enum State {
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
        }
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

    fn on_negotiate(&mut self, token: &[u8]) -> ServerStep {
        if matches!(self.state, State::AwaitAuthenticate(_)) {
            self.anomaly(AnomalyKind::Renegotiate, "second NEGOTIATE in one exchange");
        }
        let msg = match parse_negotiate(token) {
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
        let msg = match parse_authenticate(token, pending.challenge.flags, &self.persona.limits) {
            Ok(m) => m,
            Err(e) => return self.fail(e),
        };
        for a in &msg.anomalies {
            self.push_event(NtlmEvent::Anomaly { anomaly: a.clone() });
        }
        let scheme = classify(&msg);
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

        let mut keys = None;
        let verification = if scheme == ResponseScheme::Anonymous {
            Verification::Anonymous
        } else if msg.user.is_empty() {
            Verification::UnknownAccount
        } else {
            let domain = (!msg.domain.is_empty()).then_some(msg.domain.text.as_str());
            match policy.known_password(service, &msg.user.text, domain) {
                None => Verification::UnknownAccount,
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
        self.push_event(NtlmEvent::Authenticate {
            message: Box::new(msg.clone()),
            scheme,
        });
        self.push_event(NtlmEvent::Verification { verification });
        self.state = State::Done;
        ServerStep::Authenticated(Box::new(AuthOutcome {
            credential,
            scheme,
            verification,
            keys,
            message: msg,
        }))
    }
}
