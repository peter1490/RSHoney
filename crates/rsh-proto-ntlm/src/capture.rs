//! Credential extraction: `rsh_base::CapturedCredential` and offline-cracking lines.

use rsh_base::{CapturedCredential, CapturedSecret};

use crate::messages::AuthenticateMessage;
use crate::verify::{ResponseScheme, lm_looks_ess};
use crate::wire::{NtlmString, hex};

/// `CapturedCredential::mechanism` for every NTLM attempt, raw or inside SPNEGO.
pub const MECHANISM: &str = "ntlm";

fn usable_in_line(s: &str) -> bool {
    !s.chars().any(|c| c == ':' || c.is_control())
}

/// The attempt in the line format of the common offline crackers:
///
/// * `ntlmv1` / `ntlmv1-ess` — `user::domain:LM(48 hex):NT(48 hex):server challenge(16 hex)`
///   (hashcat mode 5500, which recognises ESS from the zero-padded LM field);
/// * `ntlmv2` — `user::domain:server challenge:NTProofStr:blob` (hashcat mode 5600).
///
/// `None` for other schemes, and when the user or domain contains `:` or control characters
/// (the line could not be parsed back).
pub fn crackable_line(
    scheme: ResponseScheme,
    msg: &AuthenticateMessage,
    server_challenge: &[u8; 8],
) -> Option<String> {
    let user = &msg.user.text;
    let domain = &msg.domain.text;
    if !usable_in_line(user) || !usable_in_line(domain) || user.is_empty() {
        return None;
    }
    match scheme {
        ResponseScheme::NtlmV1 | ResponseScheme::NtlmV1Ess => {
            let nt = &msg.nt_response;
            let lm: &[u8] = match msg.lm_response.len() {
                24 => &msg.lm_response,
                // No LM response: the NT response stands in for it (NoLMResponseNTLMv1),
                // which keeps hashcat from mistaking the line for ESS.
                0 if scheme == ResponseScheme::NtlmV1 => nt,
                _ => return None,
            };
            if scheme == ResponseScheme::NtlmV1Ess && !lm_looks_ess(lm) {
                return None;
            }
            Some(format!(
                "{user}::{domain}:{}:{}:{}",
                hex(lm),
                hex(nt),
                hex(server_challenge)
            ))
        }
        ResponseScheme::NtlmV2 => {
            let proof = msg.nt_response.get(..16)?;
            let blob = msg.nt_response.get(16..)?;
            Some(format!(
                "{user}::{domain}:{}:{}:{}",
                hex(server_challenge),
                hex(proof),
                hex(blob)
            ))
        }
        _ => None,
    }
}

fn non_empty(s: &NtlmString) -> Option<String> {
    (!s.is_empty()).then(|| s.text.clone())
}

/// The captured credential of an AUTHENTICATE message.
///
/// `response` holds `LM ‖ NT` for NTLMv1 schemes (48 bytes, so an ESS client challenge is not
/// lost), the full NT response for NTLMv2, and whatever was sent otherwise. `challenge` is the
/// 8-byte server challenge.
pub fn captured_credential(
    msg: &AuthenticateMessage,
    scheme: ResponseScheme,
    server_challenge: &[u8; 8],
) -> CapturedCredential {
    let secret = match scheme {
        ResponseScheme::Anonymous => CapturedSecret::None,
        _ => {
            let response = match scheme {
                ResponseScheme::NtlmV2 => msg.nt_response.clone(),
                ResponseScheme::Lm => msg.lm_response.clone(),
                _ => {
                    let mut r = msg.lm_response.clone();
                    r.extend_from_slice(&msg.nt_response);
                    r
                }
            };
            CapturedSecret::ChallengeResponse {
                scheme: scheme.label().to_owned(),
                challenge: server_challenge.to_vec(),
                response,
                crackable: crackable_line(scheme, msg, server_challenge),
            }
        }
    };
    CapturedCredential {
        mechanism: MECHANISM.to_owned(),
        username: non_empty(&msg.user),
        domain: non_empty(&msg.domain),
        workstation: non_empty(&msg.workstation),
        secret,
    }
}
