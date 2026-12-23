//! Recognition of NegoEx tokens ([MS-NEGOEX]), the negotiation mechanism a client offers
//! under the SPNEGO OID 1.3.6.1.4.1.311.2.2.30 and uses for mechanisms such as PKU2U.
//!
//! The acceptor never accepts NegoEx. It decodes the messages far enough to report what the
//! client offered: the authentication schemes and extensions, the sizes of the exchanged
//! tokens, checksum types and alerts. Decoding is tolerant (it stops at the first message
//! that does not hold together and says so) and bounded by the input length and
//! [`Limits::max_negoex_items`].

use serde::{Deserialize, Serialize};

use crate::persona::Limits;
use crate::wire::{HexBytes, array_at, u16_at, u32_at, u64_at};

/// The signature every NegoEx message starts with.
pub const NEGOEX_SIGNATURE: [u8; 8] = *b"NEGOEXTS";

/// Length of `MESSAGE_HEADER`.
const HEADER_LEN: usize = 40;

/// The `MESSAGE_TYPE` of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NegoExKind {
    InitiatorNego,
    AcceptorNego,
    InitiatorMetaData,
    AcceptorMetaData,
    Challenge,
    ApRequest,
    Verify,
    Alert,
    Other,
}

impl NegoExKind {
    fn from_code(code: u32) -> Self {
        match code {
            0 => Self::InitiatorNego,
            1 => Self::AcceptorNego,
            2 => Self::InitiatorMetaData,
            3 => Self::AcceptorMetaData,
            4 => Self::Challenge,
            5 => Self::ApRequest,
            6 => Self::Verify,
            7 => Self::Alert,
            _ => Self::Other,
        }
    }
}

/// One extension of a negotiation message; only its type and size are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegoExExtension {
    pub extension_type: u32,
    pub len: usize,
}

/// The part of a message after its header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "body", rename_all = "snake_case")]
pub enum NegoExBody {
    /// `NEGO_MESSAGE`: what the client offers.
    Nego {
        random: HexBytes,
        protocol_version: u64,
        /// GUIDs of the offered authentication schemes, in order.
        auth_schemes: Vec<String>,
        extensions: Vec<NegoExExtension>,
    },
    /// `EXCHANGE_MESSAGE`: meta data, a challenge or an AP request of one scheme.
    Exchange { auth_scheme: String, len: usize },
    /// `VERIFY_MESSAGE`: the checksum over the negotiation.
    Verify {
        auth_scheme: String,
        checksum_scheme: u32,
        checksum_type: u32,
        len: usize,
    },
    /// `ALERT_MESSAGE`.
    Alert {
        auth_scheme: String,
        error_code: u32,
        /// The types of the alerts.
        alerts: Vec<u32>,
    },
    /// An unknown message type, or a body that does not fit its message.
    Unparsed,
}

/// One NegoEx message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegoExMessage {
    pub kind: NegoExKind,
    /// The message type as sent.
    pub message_type: u32,
    pub sequence: u32,
    pub header_len: u32,
    pub message_len: u32,
    pub conversation_id: String,
    pub body: NegoExBody,
    /// A list of the body held more than [`Limits::max_negoex_items`] entries; the first ones
    /// are kept.
    #[serde(default)]
    pub truncated: bool,
}

/// The messages of one NegoEx token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegoExToken {
    pub messages: Vec<NegoExMessage>,
    /// False when bytes remain that are no further message, or the item limit was reached.
    pub complete: bool,
}

impl NegoExToken {
    /// The GUIDs of every authentication scheme offered by the negotiation messages.
    pub fn auth_schemes(&self) -> impl Iterator<Item = &str> {
        self.messages
            .iter()
            .filter_map(|m| match &m.body {
                NegoExBody::Nego { auth_schemes, .. } => Some(auth_schemes),
                _ => None,
            })
            .flatten()
            .map(String::as_str)
    }
}

/// True when the token starts with a NegoEx message.
pub fn is_negoex_token(token: &[u8]) -> bool {
    token.starts_with(&NEGOEX_SIGNATURE)
}

/// A GUID in its usual text form (the first three fields are little-endian).
fn guid(b: &[u8; 16]) -> String {
    let [a0, a1, a2, a3, b0, b1, c0, c1, d @ ..] = *b;
    let d4: String = d.iter().skip(2).map(|x| format!("{x:02x}")).collect();
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{d4}",
        u32::from_le_bytes([a0, a1, a2, a3]),
        u16::from_le_bytes([b0, b1]),
        u16::from_le_bytes([c0, c1]),
        d[0],
        d[1],
    )
}

fn guid_at(m: &[u8], at: usize) -> Option<String> {
    array_at::<16>(m, at).map(|b| guid(&b))
}

/// The bytes a `BYTE_VECTOR` at `at` refers to, inside the message.
fn byte_vector(m: &[u8], at: usize) -> Option<&[u8]> {
    let offset = usize::try_from(u32_at(m, at)?).ok()?;
    let len = usize::try_from(u32_at(m, at.checked_add(4)?)?).ok()?;
    if len == 0 {
        return Some(&[]);
    }
    m.get(offset..offset.checked_add(len)?)
}

/// The first `max` elements of an array vector (`ArrayOffset`, `USHORT` count) at `at`,
/// `size` bytes each; `cut` is set when there are more. `None` when those do not fit the
/// message.
fn array_vector<'a>(
    m: &'a [u8],
    at: usize,
    size: usize,
    max: usize,
    cut: &mut bool,
) -> Option<Vec<&'a [u8]>> {
    let offset = usize::try_from(u32_at(m, at)?).ok()?;
    let count = usize::from(u16_at(m, at.checked_add(4)?)?);
    let kept = count.min(max);
    *cut |= count > kept;
    if kept == 0 {
        return Some(Vec::new());
    }
    let array = m.get(offset..offset.checked_add(kept.checked_mul(size)?)?)?;
    Some(array.chunks_exact(size).collect())
}

fn body(kind: NegoExKind, m: &[u8], max: usize, cut: &mut bool) -> Option<NegoExBody> {
    Some(match kind {
        NegoExKind::InitiatorNego | NegoExKind::AcceptorNego => {
            let auth_schemes = array_vector(m, 80, 16, max, cut)?
                .into_iter()
                .map(|g| guid_at(g, 0))
                .collect::<Option<Vec<_>>>()?;
            let extensions = array_vector(m, 88, 12, max, cut)?
                .into_iter()
                .map(|e| {
                    let (extension_type, offset, len) =
                        (u32_at(e, 0)?, u32_at(e, 4)?, u32_at(e, 8)?);
                    let len = usize::try_from(len).ok()?;
                    let offset = usize::try_from(offset).ok()?;
                    if len != 0 {
                        m.get(offset..offset.checked_add(len)?)?;
                    }
                    Some(NegoExExtension {
                        extension_type,
                        len,
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            NegoExBody::Nego {
                random: HexBytes(m.get(40..72)?.to_vec()),
                protocol_version: u64_at(m, 72)?,
                auth_schemes,
                extensions,
            }
        }
        NegoExKind::InitiatorMetaData
        | NegoExKind::AcceptorMetaData
        | NegoExKind::Challenge
        | NegoExKind::ApRequest => NegoExBody::Exchange {
            auth_scheme: guid_at(m, 40)?,
            len: byte_vector(m, 56)?.len(),
        },
        NegoExKind::Verify => NegoExBody::Verify {
            auth_scheme: guid_at(m, 40)?,
            checksum_scheme: u32_at(m, 60)?,
            checksum_type: u32_at(m, 64)?,
            len: byte_vector(m, 68)?.len(),
        },
        NegoExKind::Alert => NegoExBody::Alert {
            auth_scheme: guid_at(m, 40)?,
            error_code: u32_at(m, 56)?,
            alerts: array_vector(m, 60, 12, max, cut)?
                .into_iter()
                .map(|a| u32_at(a, 0))
                .collect::<Option<Vec<_>>>()?,
        },
        NegoExKind::Other => return None,
    })
}

/// Decodes the messages of a NegoEx token; `None` when it does not start with one.
pub fn parse_negoex(token: &[u8], limits: &Limits) -> Option<NegoExToken> {
    if !is_negoex_token(token) {
        return None;
    }
    let max = limits.max_negoex_items;
    let mut messages = Vec::new();
    let mut rest = token;
    while !rest.is_empty() && messages.len() < max {
        let Some(message) = next(rest, max) else {
            break;
        };
        let len = usize::try_from(message.message_len).unwrap_or(usize::MAX);
        messages.push(message);
        rest = rest.get(len..).unwrap_or_default();
    }
    Some(NegoExToken {
        messages,
        complete: rest.is_empty(),
    })
}

/// The message at the start of `input`; `None` when there is no whole message there.
fn next(input: &[u8], max: usize) -> Option<NegoExMessage> {
    if !is_negoex_token(input) {
        return None;
    }
    let message_type = u32_at(input, 8)?;
    let message_len = u32_at(input, 20)?;
    let len = usize::try_from(message_len).ok()?;
    if len < HEADER_LEN {
        return None;
    }
    let m = input.get(..len)?;
    let kind = NegoExKind::from_code(message_type);
    let mut truncated = false;
    let body = body(kind, m, max, &mut truncated);
    Some(NegoExMessage {
        kind,
        message_type,
        sequence: u32_at(m, 12)?,
        header_len: u32_at(m, 16)?,
        message_len,
        conversation_id: guid_at(m, 24)?,
        truncated: truncated && body.is_some(),
        body: body.unwrap_or(NegoExBody::Unparsed),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_text_form() {
        let bytes: [u8; 16] = [
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(guid(&bytes), "00112233-4455-6677-8899-aabbccddeeff");
    }
}
