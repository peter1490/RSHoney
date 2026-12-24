//! The refusals of [`Strictness`] that depend only on the AUTHENTICATE message and the
//! CHALLENGE it answers.

use crate::flags::NegotiateFlags;
use crate::messages::{
    Anomaly, AnomalyKind, AuthenticateMessage, AvPairs, SESSION_KEY_FIELD, av_id,
};
use crate::persona::{CheckAction, Strictness};

/// Why the message is refused before any account is looked up, if it is.
pub(crate) fn refusal(
    strictness: &Strictness,
    msg: &AuthenticateMessage,
    challenge_target_info: &[u8],
) -> Option<&'static str> {
    let reject = |a: CheckAction| a == CheckAction::Reject;
    // The session key field is judged by `wrong_session_key_length`.
    if reject(strictness.field_outside_message)
        && msg
            .anomalies
            .iter()
            .any(|a| a.kind == AnomalyKind::FieldOutOfBounds && !is_session_key(a))
    {
        return Some("payload field outside the message");
    }
    // Only an NTLMv2 response has a structure to decode.
    if msg.nt_response.len() <= 24 {
        return None;
    }
    if reject(strictness.undecodable_av_pairs)
        && !msg.ntlmv2.as_ref().is_some_and(|v| decodes(&v.av_pairs))
    {
        return Some("NTLMv2 response does not decode");
    }
    if reject(strictness.av_pairs_not_echoed)
        && !msg
            .ntlmv2
            .as_ref()
            .is_some_and(|v| echoes(&v.av_pairs, challenge_target_info))
    {
        return Some("AV pairs of the CHALLENGE not echoed");
    }
    None
}

/// Key exchange negotiated and an encrypted session key that is not 16 bytes. A message
/// whose session key field points outside it is read by `smbd` as one too old to have the
/// field: its own flags are not looked at either.
pub(crate) fn wrong_session_key_length(
    msg: &AuthenticateMessage,
    challenge_flags: NegotiateFlags,
) -> bool {
    challenge_flags.contains(NegotiateFlags::NEGOTIATE_KEY_EXCH)
        && (msg.anomalies.iter().any(is_session_key)
            || (msg
                .effective_flags
                .contains(NegotiateFlags::NEGOTIATE_KEY_EXCH)
                && msg.encrypted_random_session_key.len() != 16))
}

fn is_session_key(a: &Anomaly) -> bool {
    a.kind == AnomalyKind::FieldOutOfBounds && a.detail.starts_with(SESSION_KEY_FIELD)
}

/// The list ends in `MsvAvEOL` and each known value has the form of its type.
fn decodes(pairs: &AvPairs) -> bool {
    pairs.terminated
        && pairs.pairs.iter().all(|p| {
            let len = p.value.len();
            match p.id {
                av_id::NB_COMPUTER_NAME
                | av_id::NB_DOMAIN_NAME
                | av_id::DNS_COMPUTER_NAME
                | av_id::DNS_DOMAIN_NAME
                | av_id::DNS_TREE_NAME
                | av_id::TARGET_NAME => len % 2 == 0,
                av_id::FLAGS => len >= 4,
                av_id::TIMESTAMP => len >= 8,
                av_id::SINGLE_HOST => len >= 48,
                av_id::CHANNEL_BINDINGS => len >= 16,
                _ => true,
            }
        })
}

/// Every pair of the CHALLENGE is in the response with the same value (the first pair of
/// each identifier counts).
fn echoes(pairs: &AvPairs, challenge_target_info: &[u8]) -> bool {
    // The list is the server's own: it has no anomalies worth keeping.
    let sent = AvPairs::parse(challenge_target_info, usize::MAX, &mut Vec::new());
    sent.pairs
        .iter()
        .all(|p| pairs.get(p.id) == Some(p.value.as_slice()))
}
