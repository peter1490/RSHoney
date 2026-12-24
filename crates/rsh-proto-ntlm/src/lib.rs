//! `rsh-proto-ntlm` — the server side of NTLM and SPNEGO for every RSHoney engine that
//! needs it (HTTP, SMTP, SMB, RDP, LDAP, TDS).
//!
//! Engines only shuttle opaque tokens through [`rsh_base::TokenExchange`]; all NTLM knowledge
//! lives here. The crate is synchronous and performs no I/O. Time and randomness come from
//! [`rsh_base::Env`]; everything an attacker can observe in the CHALLENGE and SPNEGO tokens
//! comes from an [`NtlmPersona`].
//!
//! * [`messages`] — tolerant, lossless NTLMSSP codec (NEGOTIATE, CHALLENGE, AUTHENTICATE,
//!   AV pairs, VERSION, NTLMv2 blob, MIC);
//! * [`challenge`] — persona-driven CHALLENGE construction;
//! * [`capture`] — [`rsh_base::CapturedCredential`] with hashcat-format crackable lines;
//! * [`verify`] — honey-account verification, session keys and MIC (MS-NLMP §3.3–3.4);
//! * [`checks`] — NTLMv2 timestamp window, channel bindings (EPA) and `MsvAvSingleHost`;
//! * [`krb`] — recognition of Kerberos AP-REQ tokens offered to the NTLM acceptor;
//! * [`negoex`] — recognition of NegoEx tokens, never accepted;
//! * [`session`] — signing and sealing after authentication;
//! * [`spnego`] — minimal DER for NegTokenInit / NegTokenInit2 / NegTokenResp;
//! * [`server`] — the synchronous acceptor state machine;
//! * [`exchange`] — [`NtlmFactory`], the [`rsh_base::TokenExchangeFactory`];
//! * [`http`] — `Authorization` / `WWW-Authenticate` helpers;
//! * [`client`] — a minimal test client for engine tests.
#![forbid(unsafe_code)]

pub mod capture;
pub mod challenge;
pub mod checks;
pub mod client;
pub mod crypto;
pub mod error;
pub mod events;
pub mod exchange;
pub mod flags;
pub mod http;
pub mod krb;
pub mod messages;
pub mod negoex;
pub mod persona;
pub mod server;
pub mod session;
pub mod spnego;
mod strict;
pub mod verify;
pub mod wire;

pub use capture::{MECHANISM, captured_credential, crackable_line};
pub use challenge::{BuiltChallenge, build_challenge, build_connectionless_challenge};
pub use checks::{
    ChannelBindingReport, ChannelBindingSource, ChannelBindingStatus, ChannelBindings,
    CheckResults, SingleHostReport, TimestampReport, run_checks,
};
pub use error::{NtlmError, PersonaError};
pub use events::{NtlmEvent, NtlmObserver, Verification};
pub use exchange::{NtlmExchange, NtlmFactory, SpnegoExchange};
pub use flags::NegotiateFlags;
pub use http::{HttpAuthScheme, HttpAuthorization, parse_authorization, www_authenticate};
pub use krb::{KerberosMessageKind, KerberosToken, is_kerberos_token, parse_kerberos_token};
pub use messages::{
    Anomaly, AnomalyKind, AuthenticateMessage, AvPair, AvPairs, ChallengeMessage, NegotiateMessage,
    NtlmV2Response, NtlmVersion, SingleHostData, parse_authenticate, parse_authenticate_with,
    parse_challenge, parse_challenge_with, parse_negotiate, parse_negotiate_with,
};
pub use negoex::{
    NegoExBody, NegoExExtension, NegoExKind, NegoExMessage, NegoExToken, is_negoex_token,
    parse_negoex,
};
pub use persona::{
    AuthenticateChecks, AvTemplate, ChallengeHeader, ChallengeLayout, ChannelBindingEnforcement,
    ChannelBindingPolicy, CheckAction, ConnectionlessPolicy, EmitWhen, EmptyOffset, FieldMaxLen,
    FlagPolicy, FlagRule, Limits, MaxLenPolicy, MaxLenRule, MechListMicPolicy, NtlmIdentity,
    NtlmPersona, PayloadItem, SingleHostPolicy, SpnegoPersona, Strictness, TargetNamePolicy,
    TargetNameSource, TargetType, TimestampCheck, VersionField,
};
pub use server::{AuthOutcome, NtlmServer, ServerStep};
pub use session::{Protection, Role, SessionSecurity};
pub use spnego::{
    NegState, NegTokenInit, NegTokenResp, NegotiationToken, Oid, neg_token_init2_hint,
};
pub use verify::{MicStatus, ResponseScheme, SessionKeys, VerifyFailure, verify_response};
pub use wire::{HexBytes, NtlmString, OemCodePage};
