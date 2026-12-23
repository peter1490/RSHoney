//! Channel binding: what a bind token says about the channel it was sent on.
//!
//! The engine does not authenticate with this and refuses nothing because of it (the token
//! exchange and the persona's security rules do that). It reports it, because whether a
//! client sends a binding, and whether it is the one for the decoy's certificate, tells a
//! direct client from a relayed one and one tool from another.
//!
//! Two carriers are readable without a key: the AV pairs of an NTLMv2 AUTHENTICATE message
//! (MS-NLMP 2.2.2.1), bare or inside SPNEGO, and the GS2 header of a SASL first message
//! (RFC 5801). A Kerberos client puts its binding inside the encrypted authenticator, which
//! only the key holder can read, so nothing is reported for it.

use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};

use crate::octets::Octets;

const SIGNATURE: &[u8] = b"NTLMSSP\0";
/// Offset of the AV pairs in an NTLMv2 response: the proof, then the fixed part of the
/// client challenge.
const AV_PAIRS_AT: usize = 16 + 28;
const AV_TARGET_NAME: u16 = 9;
const AV_CHANNEL_BINDINGS: u16 = 10;
/// Most AV pairs walked, most bytes of one value kept, most bytes of a GS2 binding name.
const MAX_AV_PAIRS: usize = 64;
const MAX_VALUE: usize = 512;
const MAX_CB_NAME: usize = 64;

/// What one bind token carries about channel binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "carrier", rename_all = "snake_case")]
pub enum ChannelBinding {
    /// An NTLM AUTHENTICATE message.
    Ntlm {
        /// `MsvAvChannelBindings` as sent; `None` when the pair is not there (always for an
        /// NTLMv1 or anonymous response). Sixteen zero bytes mean the client had none.
        value: Option<Octets>,
        /// `MsvAvTargetName`: the service principal the client meant to reach.
        target_name: Option<String>,
        /// Whether the value is the one for the server certificate of this connection.
        /// `None` without a value, without TLS, or when the handler gave no certificate
        /// hash.
        matches: Option<bool>,
    },
    /// The GS2 header of a SCRAM or GS2 first message.
    Gs2 {
        /// `n` (the client does not do channel binding), `y` (it does and thinks the server
        /// does not) or `p=<type>`.
        flag: String,
    },
}

/// The value a client holding `tls-server-end-point` bindings for a certificate with this
/// hash (RFC 5929) puts in `MsvAvChannelBindings`: the MD5 of the GSS channel bindings
/// structure (RFC 4121 §4.1.1.2) with empty addresses.
pub fn expected_ntlm_value(certificate_hash: &[u8]) -> [u8; 16] {
    const PREFIX: &[u8] = b"tls-server-end-point:";
    let length = u32::try_from(PREFIX.len().saturating_add(certificate_hash.len()));
    let mut h = Md5::new();
    // Initiator and acceptor address: type and length, all zero.
    h.update([0u8; 16]);
    h.update(length.unwrap_or(u32::MAX).to_le_bytes());
    h.update(PREFIX);
    h.update(certificate_hash);
    h.finalize().into()
}

/// Reads what `token`, sent with SASL `mechanism` (`None` for a vendor authentication
/// choice), says about channel binding. `certificate_hash` is that of the connection's
/// server certificate, when the connection is TLS and the hash is known.
pub fn inspect(
    mechanism: Option<&str>,
    token: &[u8],
    certificate_hash: Option<&[u8]>,
) -> Option<ChannelBinding> {
    if mechanism.is_some_and(uses_gs2) {
        return gs2(token);
    }
    ntlm(token, certificate_hash)
}

fn uses_gs2(mechanism: &str) -> bool {
    let m = mechanism.to_ascii_uppercase();
    m.starts_with("SCRAM-")
        || m.starts_with("GS2-")
        || m.ends_with("-PLUS")
        || matches!(m.as_str(), "OAUTHBEARER" | "SAML20" | "OPENID20")
}

fn gs2(token: &[u8]) -> Option<ChannelBinding> {
    // An optional non-standard flag comes first (RFC 5801 §4).
    let token = token.strip_prefix(b"F,").unwrap_or(token);
    let flag = match token {
        [b'n', b',', ..] => "n".to_owned(),
        [b'y', b',', ..] => "y".to_owned(),
        [b'p', b'=', rest @ ..] => {
            let end = rest.iter().take(MAX_CB_NAME + 1).position(|b| *b == b',')?;
            let name = rest.get(..end)?;
            let valid = !name.is_empty()
                && name
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
            if !valid {
                return None;
            }
            format!("p={}", String::from_utf8_lossy(name))
        }
        _ => return None,
    };
    Some(ChannelBinding::Gs2 { flag })
}

fn le16(data: &[u8], at: usize) -> Option<u16> {
    let b = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(b.try_into().ok()?))
}

fn le32(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

/// The first AUTHENTICATE message in `token` (which may be SPNEGO around it), from its
/// signature to the end of the token.
fn authenticate_message(token: &[u8]) -> Option<&[u8]> {
    token
        .windows(SIGNATURE.len())
        .enumerate()
        .filter(|(_, w)| *w == SIGNATURE)
        .filter_map(|(at, _)| token.get(at..))
        .find(|m| le32(m, 8) == Some(3))
}

fn ntlm(token: &[u8], certificate_hash: Option<&[u8]>) -> Option<ChannelBinding> {
    let message = authenticate_message(token)?;
    // NtChallengeResponseFields: length, maximum length, offset.
    let length = usize::from(le16(message, 20)?);
    let offset = usize::try_from(le32(message, 24)?).ok()?;
    let response = message.get(offset..offset.checked_add(length)?)?;
    let mut value = None;
    let mut target_name = None;
    // An NTLMv2 response announces its version twice; an NTLMv1 one has no AV pairs.
    if response.get(16..18) == Some(&[1, 1]) {
        let mut at = AV_PAIRS_AT;
        for _ in 0..MAX_AV_PAIRS {
            let (Some(id), Some(len)) = (le16(response, at), le16(response, at + 2)) else {
                break;
            };
            let start = at + 4;
            let Some(v) = response.get(start..start.saturating_add(usize::from(len))) else {
                break;
            };
            let kept = v.get(..MAX_VALUE).unwrap_or(v);
            match id {
                0 => break,
                AV_TARGET_NAME if target_name.is_none() => target_name = Some(utf16(kept)),
                AV_CHANNEL_BINDINGS if value.is_none() => value = Some(Octets(kept.to_vec())),
                _ => {}
            }
            at = start.saturating_add(usize::from(len));
        }
    }
    let matches = match (&value, certificate_hash) {
        (Some(v), Some(hash)) => Some(v.0 == expected_ntlm_value(hash)),
        _ => None,
    };
    Some(ChannelBinding::Ntlm {
        value,
        target_name,
        matches,
    })
}

fn utf16(bytes: &[u8]) -> String {
    let units = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes(c.try_into().unwrap_or_default()));
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}
