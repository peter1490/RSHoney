//! Response classification and, for honey accounts, verification and key derivation
//! (MS-NLMP §3.3.1, §3.3.2, §3.4.5).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::crypto::{des7, desl, hmac_md5, lm_hash, md4, md5, nt_hash, ntowf_v2, rc4k};
use crate::flags::NegotiateFlags;
use crate::messages::{AuthenticateMessage, MIC_OFFSET};
use crate::session::{Role, SessionSecurity};
use crate::wire::ct_eq;

/// The response scheme the client used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseScheme {
    /// Anonymous: no user, no responses.
    Anonymous,
    /// NTLMv1 (DES of the server challenge).
    NtlmV1,
    /// NTLMv1 with extended session security (client challenge mixed in).
    NtlmV1Ess,
    /// NTLMv2.
    NtlmV2,
    /// Only an LM / LMv2 response.
    Lm,
    /// Response lengths that match no scheme.
    Unknown,
}

impl ResponseScheme {
    /// The `scheme` string of `CapturedSecret::ChallengeResponse`.
    pub fn label(self) -> &'static str {
        match self {
            Self::Anonymous => "anonymous",
            Self::NtlmV1 => "ntlmv1",
            Self::NtlmV1Ess => "ntlmv1-ess",
            Self::NtlmV2 => "ntlmv2",
            Self::Lm => "lm",
            Self::Unknown => "unknown",
        }
    }
}

/// True when the LM response has the shape of an ESS client challenge (8 bytes + 16 zeros).
pub(crate) fn lm_looks_ess(lm: &[u8]) -> bool {
    lm.len() == 24 && lm.get(8..).is_some_and(|t| t.iter().all(|b| *b == 0))
}

/// Classifies an AUTHENTICATE message by response lengths and the ESS flag.
pub fn classify(msg: &AuthenticateMessage) -> ResponseScheme {
    if msg.is_anonymous() {
        return ResponseScheme::Anonymous;
    }
    match msg.nt_response.len() {
        24 => {
            if msg
                .effective_flags
                .contains(NegotiateFlags::NEGOTIATE_EXTENDED_SESSIONSECURITY)
            {
                ResponseScheme::NtlmV1Ess
            } else {
                ResponseScheme::NtlmV1
            }
        }
        n if n > 24 => ResponseScheme::NtlmV2,
        0 if msg.lm_response.len() == 24 => ResponseScheme::Lm,
        _ => ResponseScheme::Unknown,
    }
}

/// Keys derived for a verified honey-account authentication.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKeys {
    pub session_base_key: [u8; 16],
    pub key_exchange_key: [u8; 16],
    /// The key SMB signing, CredSSP and SPNEGO mechListMIC build on.
    pub exported_session_key: [u8; 16],
    /// Flags governing session security (those of the AUTHENTICATE message).
    pub flags: NegotiateFlags,
    /// The scheme that verified (may differ from the classification when a client's ESS
    /// flag and response disagree).
    pub scheme: ResponseScheme,
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys")
            .field("flags", &self.flags)
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl SessionKeys {
    /// Signing and sealing state for this session.
    pub fn session_security(&self, role: Role) -> SessionSecurity {
        SessionSecurity::new(&self.exported_session_key, self.flags, role)
    }
}

/// Outcome of the MIC check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MicStatus {
    /// The client did not announce a MIC.
    NotPresent,
    /// The MIC verified.
    Valid,
    /// A MIC was announced but no transcript was available to check it.
    NotChecked,
}

/// Why a honey-account verification failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyFailure {
    /// The response does not match the account's password.
    WrongPassword,
    /// Key exchange negotiated but the encrypted session key is not 16 bytes.
    BadEncryptedSessionKey,
    /// The MIC was announced but the message has no MIC field.
    MicMissing,
    /// The MIC does not match.
    MicMismatch,
    /// The response matches no scheme that can be verified.
    UnsupportedScheme,
    /// The NTLMv2 timestamp lies outside the persona's window.
    TimestampSkew,
    /// `MsvAvChannelBindings` does not match the channel.
    ChannelBindingMismatch,
    /// The persona requires channel bindings and the client sent none.
    ChannelBindingMissing,
    /// `MsvAvSingleHost` carries the decoy's own machine identifier.
    SingleHostLocalMachine,
    /// The persona refuses this response scheme for the account
    /// ([`crate::Strictness::ntlmv1_known_account`]).
    SchemeRefused,
}

/// The three messages of the exchange, for the MIC.
#[derive(Clone, Copy, Debug)]
pub struct Transcript<'a> {
    pub negotiate: &'a [u8],
    pub challenge: &'a [u8],
    pub authenticate: &'a [u8],
}

fn v1_matches(key: &[u8; 16], challenge: &[u8; 8], response: &[u8]) -> bool {
    ct_eq(&desl(key, challenge), response)
}

fn first8(b: &[u8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    for (d, s) in out.iter_mut().zip(b) {
        *d = *s;
    }
    out
}

/// `KXKEY` for NTLMv1 (MS-NLMP §3.4.5.1).
pub(crate) fn kxkey_v1(
    flags: NegotiateFlags,
    ess: bool,
    base: &[u8; 16],
    lmowf: &[u8; 16],
    lm_response: &[u8],
    server_challenge: &[u8; 8],
) -> [u8; 16] {
    let lm8 = first8(lm_response);
    if ess {
        hmac_md5(base, &[server_challenge, &lm8])
    } else if flags.contains(NegotiateFlags::NEGOTIATE_LM_KEY) {
        let mut k1 = [0u8; 7];
        k1.copy_from_slice(&lmowf[0..7]);
        let k2 = [lmowf[7], 0xbd, 0xbd, 0xbd, 0xbd, 0xbd, 0xbd];
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&des7(&k1, &lm8));
        out[8..16].copy_from_slice(&des7(&k2, &lm8));
        out
    } else if flags.contains(NegotiateFlags::REQUEST_NON_NT_SESSION_KEY) {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&lmowf[0..8]);
        out
    } else {
        *base
    }
}

/// NTLMv2 domain candidates, in order: as sent, upper-cased, empty.
fn domain_candidates(domain: &str) -> Vec<String> {
    let mut out = vec![domain.to_owned()];
    let upper = domain.to_uppercase();
    if !out.contains(&upper) {
        out.push(upper);
    }
    if !out.iter().any(String::is_empty) {
        out.push(String::new());
    }
    out
}

/// Verifies the response of `msg` against `password`, derives the session keys and checks
/// the MIC when the client announced one and `transcript` is given.
pub fn verify_response(
    password: &str,
    msg: &AuthenticateMessage,
    server_challenge: &[u8; 8],
    transcript: Option<&Transcript<'_>>,
) -> Result<(SessionKeys, MicStatus), VerifyFailure> {
    let flags = msg.effective_flags;
    let nt = nt_hash(password);
    let scheme = classify(msg);
    let (base, kx, scheme) = match scheme {
        ResponseScheme::NtlmV2 => {
            let (Some(proof), Some(blob)) = (msg.nt_response.get(..16), msg.nt_response.get(16..))
            else {
                return Err(VerifyFailure::UnsupportedScheme);
            };
            let mut found = None;
            for dom in domain_candidates(&msg.domain.text) {
                let key = ntowf_v2(&nt, &msg.user.text, &dom);
                let expect = hmac_md5(&key, &[server_challenge, blob]);
                if ct_eq(&expect, proof) {
                    found = Some(hmac_md5(&key, &[&expect]));
                    break;
                }
            }
            let base = found.ok_or(VerifyFailure::WrongPassword)?;
            (base, base, ResponseScheme::NtlmV2)
        }
        ResponseScheme::NtlmV1 | ResponseScheme::NtlmV1Ess | ResponseScheme::Lm => {
            let lmowf = lm_hash(password);
            let lm = &msg.lm_response;
            let ntr = &msg.nt_response;
            let ess_chal = {
                let h = md5(&[server_challenge, &first8(lm)]);
                first8(&h)
            };
            let matched_ess = if scheme == ResponseScheme::Lm {
                if v1_matches(&lmowf, server_challenge, lm) {
                    Some(false)
                } else {
                    None
                }
            } else {
                let ess_ok = lm.len() >= 8 && v1_matches(&nt, &ess_chal, ntr);
                let plain_ok = v1_matches(&nt, server_challenge, ntr);
                // Prefer the mode the flags announce, accept the other one.
                match (scheme == ResponseScheme::NtlmV1Ess, ess_ok, plain_ok) {
                    (true, true, _) | (false, true, false) => Some(true),
                    (_, _, true) => Some(false),
                    _ => None,
                }
            };
            let ess = matched_ess.ok_or(VerifyFailure::WrongPassword)?;
            let base = md4(&nt);
            let kx = kxkey_v1(flags, ess, &base, &lmowf, lm, server_challenge);
            let s = match (scheme, ess) {
                (ResponseScheme::Lm, _) => ResponseScheme::Lm,
                (_, true) => ResponseScheme::NtlmV1Ess,
                _ => ResponseScheme::NtlmV1,
            };
            (base, kx, s)
        }
        ResponseScheme::Anonymous | ResponseScheme::Unknown => {
            return Err(VerifyFailure::UnsupportedScheme);
        }
    };

    let exported = if flags.contains(NegotiateFlags::NEGOTIATE_KEY_EXCH) {
        let enc = &msg.encrypted_random_session_key;
        if enc.len() != 16 {
            return Err(VerifyFailure::BadEncryptedSessionKey);
        }
        let dec = rc4k(&kx, enc);
        <[u8; 16]>::try_from(dec.as_slice()).map_err(|_| VerifyFailure::BadEncryptedSessionKey)?
    } else {
        kx
    };

    let mic = if msg.mic_announced() {
        let Some(mic) = msg.mic else {
            return Err(VerifyFailure::MicMissing);
        };
        match transcript {
            None => MicStatus::NotChecked,
            Some(t) => {
                let expect = compute_mic(&exported, t.negotiate, t.challenge, t.authenticate);
                if expect.is_some_and(|e| ct_eq(&e, &mic)) {
                    MicStatus::Valid
                } else {
                    return Err(VerifyFailure::MicMismatch);
                }
            }
        }
    } else {
        MicStatus::NotPresent
    };

    Ok((
        SessionKeys {
            session_base_key: base,
            key_exchange_key: kx,
            exported_session_key: exported,
            flags,
            scheme,
        },
        mic,
    ))
}

/// The MIC over NEGOTIATE ‖ CHALLENGE ‖ AUTHENTICATE (with its MIC field zeroed).
/// `None` when `authenticate` is too short to hold a MIC.
pub fn compute_mic(
    exported_session_key: &[u8; 16],
    negotiate: &[u8],
    challenge: &[u8],
    authenticate: &[u8],
) -> Option<[u8; 16]> {
    let end = MIC_OFFSET.checked_add(16)?;
    if authenticate.len() < end {
        return None;
    }
    let mut zeroed = authenticate.to_vec();
    for b in zeroed.get_mut(MIC_OFFSET..end)? {
        *b = 0;
    }
    Some(hmac_md5(
        exported_session_key,
        &[negotiate, challenge, &zeroed],
    ))
}
