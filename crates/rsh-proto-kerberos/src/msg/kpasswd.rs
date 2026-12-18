//! Framing of the password-change service (RFC 3244; version 1 of RFC 3244 §2 reply format).
//!
//! ```text
//! request: msg-length(2) | version(2) | ap-req-length(2) | AP-REQ | KRB-PRIV
//! reply:   msg-length(2) | version(2) | ap-rep-length(2) | AP-REP | KRB-PRIV or KRB-ERROR
//! ```
//! All 16-bit fields are big-endian; the message length includes itself. Over TCP the whole
//! message is additionally preceded by the 4-octet Kerberos record length.

use serde::Serialize;

use crate::der::DecodeError;

/// A framed password-change request, split but not interpreted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KpasswdFrame {
    /// The message-length field as received.
    pub declared_length: u16,
    /// Protocol version (0x0001 change, 0xFF80 set).
    pub version: u16,
    /// The AP-REQ octets (hex when serialised).
    #[serde(with = "crate::serde_hex")]
    pub ap_req: Vec<u8>,
    /// The KRB-PRIV (or, with a zero AP-REQ length, KRB-ERROR) octets.
    #[serde(with = "crate::serde_hex")]
    pub body: Vec<u8>,
    /// Whether the declared length disagrees with the received length.
    pub length_mismatch: bool,
}

/// Splits a password-change message.
pub fn parse(bytes: &[u8]) -> Result<KpasswdFrame, DecodeError> {
    let header: [u8; 6] = bytes
        .get(..6)
        .and_then(|h| h.try_into().ok())
        .ok_or(DecodeError::Truncated)?;
    let [l0, l1, v0, v1, a0, a1] = header;
    let declared_length = u16::from_be_bytes([l0, l1]);
    let version = u16::from_be_bytes([v0, v1]);
    let ap_len = usize::from(u16::from_be_bytes([a0, a1]));
    let rest = bytes.get(6..).unwrap_or_default();
    if ap_len > rest.len() {
        return Err(DecodeError::Truncated);
    }
    let (ap_req, body) = rest.split_at(ap_len);
    Ok(KpasswdFrame {
        declared_length,
        version,
        ap_req: ap_req.to_vec(),
        body: body.to_vec(),
        length_mismatch: usize::from(declared_length) != bytes.len(),
    })
}

/// Builds a framed reply. Fails if the message exceeds 65535 octets.
pub fn frame_reply(version: u16, ap_rep: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let total = 6usize.checked_add(ap_rep.len())?.checked_add(body.len())?;
    let total16 = u16::try_from(total).ok()?;
    let ap16 = u16::try_from(ap_rep.len()).ok()?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&total16.to_be_bytes());
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&ap16.to_be_bytes());
    out.extend_from_slice(ap_rep);
    out.extend_from_slice(body);
    Some(out)
}

/// The result data carried in a reply: result code (2 octets) and result string.
pub fn result_data(code: u16, text: &[u8]) -> Vec<u8> {
    let mut out = code.to_be_bytes().to_vec();
    out.extend_from_slice(text);
    out
}

/// Builds a framed request (used by tests and by client tooling).
pub fn frame_request(version: u16, ap_req: &[u8], krb_priv: &[u8]) -> Option<Vec<u8>> {
    frame_reply(version, ap_req, krb_priv)
}
