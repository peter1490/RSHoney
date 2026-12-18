//! Recognition of Kerberos tokens offered to an NTLM-only acceptor (RFC 4120 §5.5.1,
//! RFC 4121 §4.1).
//!
//! The acceptor never accepts Kerberos. It decodes the AP-REQ far enough to report what the
//! client asked for: the ticket's realm and service name, the encryption types and key
//! versions of the ticket and the authenticator, and the AP options. Nothing is decrypted.
//! Decoding is tolerant (a missing or malformed field is `None`) and bounded by the input
//! length and [`Limits::max_name_components`].

use serde::{Deserialize, Serialize};

use crate::error::NtlmError;
use crate::persona::Limits;
use crate::spnego::{Oid, Tlv, oids, read_tlv};
use crate::wire::HexBytes;

const TAG_GSS_INITIAL: u8 = 0x60;
const TAG_OID: u8 = 0x06;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_GENERAL_STRING: u8 = 0x1b;
const TAG_UTF8_STRING: u8 = 0x0c;
/// `[APPLICATION 14]` AP-REQ.
const TAG_AP_REQ: u8 = 0x6e;
/// `[APPLICATION 15]` AP-REP.
const TAG_AP_REP: u8 = 0x6f;
/// `[APPLICATION 30]` KRB-ERROR.
const TAG_KRB_ERROR: u8 = 0x7e;
/// `[APPLICATION 1]` Ticket.
const TAG_TICKET: u8 = 0x61;

/// What kind of Kerberos message the token carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KerberosMessageKind {
    ApReq,
    ApRep,
    KrbError,
    /// A user-to-user TGT-REQ (TOK_ID 04 00).
    TgtReq,
    /// Anything else.
    Other,
}

/// `PrincipalName`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalSummary {
    pub name_type: Option<i64>,
    /// Name components, decoded lossily as UTF-8.
    pub components: Vec<String>,
    /// True when more components were sent than the limit allows.
    pub truncated: bool,
}

impl PrincipalSummary {
    /// The components joined with `/` (`HTTP/web01.corp.example`).
    pub fn display(&self) -> String {
        self.components.join("/")
    }
}

/// `EncryptedData`: only its header is reported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncPartSummary {
    pub etype: Option<i64>,
    pub kvno: Option<i64>,
    /// Length of the cipher text.
    pub cipher_len: usize,
}

/// The ticket of an AP-REQ.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketSummary {
    pub tkt_vno: Option<i64>,
    pub realm: Option<String>,
    pub sname: Option<PrincipalSummary>,
    pub enc_part: Option<EncPartSummary>,
}

/// The decoded part of an AP-REQ.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApReqSummary {
    pub pvno: Option<i64>,
    pub msg_type: Option<i64>,
    /// `ap-options` BIT STRING content (unused-bits byte first), as sent.
    pub ap_options: Option<HexBytes>,
    pub ticket: Option<TicketSummary>,
    pub authenticator: Option<EncPartSummary>,
}

/// A Kerberos token, as far as it was decoded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KerberosToken {
    /// The mechanism OID of the GSS framing; `None` for a bare Kerberos message.
    pub mech: Option<Oid>,
    /// The two-byte `TOK_ID` after the mechanism OID, as sent.
    pub tok_id: Option<HexBytes>,
    pub kind: KerberosMessageKind,
    /// The DER tag of the Kerberos message.
    pub message_tag: u8,
    /// Present for AP-REQ tokens.
    pub ap_req: Option<ApReqSummary>,
}

impl KerberosToken {
    /// Realm of the presented ticket.
    pub fn realm(&self) -> Option<&str> {
        self.ap_req.as_ref()?.ticket.as_ref()?.realm.as_deref()
    }

    /// Service name of the presented ticket, components joined with `/`.
    pub fn service_name(&self) -> Option<String> {
        Some(
            self.ap_req
                .as_ref()?
                .ticket
                .as_ref()?
                .sname
                .as_ref()?
                .display(),
        )
    }

    /// Encryption type of the presented ticket.
    pub fn ticket_etype(&self) -> Option<i64> {
        self.ap_req.as_ref()?.ticket.as_ref()?.enc_part?.etype
    }
}

/// True when `oid` is one of the Kerberos mechanism OIDs.
pub fn is_kerberos_oid(oid: &Oid) -> bool {
    [oids::KRB5, oids::MS_KRB5, oids::KRB5_U2U]
        .iter()
        .any(|o| oid.is(o))
}

/// True when `token` looks like a Kerberos token: GSS-framed with a Kerberos mechanism OID,
/// or a bare AP-REQ.
pub fn is_kerberos_token(token: &[u8]) -> bool {
    match token.first() {
        Some(&TAG_AP_REQ) => true,
        Some(&TAG_GSS_INITIAL) => read_tlv(token)
            .ok()
            .and_then(|(outer, _)| read_tlv(outer.value).ok())
            .is_some_and(|(oid, _)| {
                oid.tag == TAG_OID && is_kerberos_oid(&Oid(oid.value.to_vec()))
            }),
        _ => false,
    }
}

fn der_int(t: &Tlv<'_>) -> Option<i64> {
    if t.tag != TAG_INTEGER || t.value.is_empty() || t.value.len() > 8 {
        return None;
    }
    let negative = t.value.first().is_some_and(|b| b & 0x80 != 0);
    let init: i64 = if negative { -1 } else { 0 };
    Some(
        t.value
            .iter()
            .fold(init, |acc, b| (acc << 8) | i64::from(*b)),
    )
}

/// Iterates over the fields of a SEQUENCE: `(context tag number, inner TLV)` pairs.
fn fields<'a>(seq_value: &'a [u8]) -> Vec<(u8, Tlv<'a>)> {
    let mut out = Vec::new();
    let mut rest = seq_value;
    while !rest.is_empty() {
        let Ok((f, r)) = read_tlv(rest) else { break };
        rest = r;
        if f.tag & 0xe0 != 0xa0 {
            continue;
        }
        if let Ok((inner, _)) = read_tlv(f.value) {
            out.push((f.tag & 0x1f, inner));
        }
    }
    out
}

fn sequence_fields<'a>(t: &Tlv<'a>) -> Vec<(u8, Tlv<'a>)> {
    if t.tag != TAG_SEQUENCE {
        return Vec::new();
    }
    fields(t.value)
}

fn kerberos_string(t: &Tlv<'_>) -> Option<String> {
    matches!(t.tag, TAG_GENERAL_STRING | TAG_UTF8_STRING)
        .then(|| String::from_utf8_lossy(t.value).into_owned())
}

fn principal(t: &Tlv<'_>, limits: &Limits) -> PrincipalSummary {
    let mut out = PrincipalSummary::default();
    for (n, f) in sequence_fields(t) {
        match n {
            0 => out.name_type = der_int(&f),
            1 if f.tag == TAG_SEQUENCE => {
                let mut rest = f.value;
                while !rest.is_empty() {
                    let Ok((s, r)) = read_tlv(rest) else { break };
                    rest = r;
                    if out.components.len() >= limits.max_name_components {
                        out.truncated = true;
                        break;
                    }
                    if let Some(c) = kerberos_string(&s) {
                        out.components.push(c);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn enc_part(t: &Tlv<'_>) -> EncPartSummary {
    let mut out = EncPartSummary::default();
    for (n, f) in sequence_fields(t) {
        match n {
            0 => out.etype = der_int(&f),
            1 => out.kvno = der_int(&f),
            2 if f.tag == TAG_OCTET_STRING => out.cipher_len = f.value.len(),
            _ => {}
        }
    }
    out
}

fn ticket(t: &Tlv<'_>, limits: &Limits) -> Option<TicketSummary> {
    if t.tag != TAG_TICKET {
        return None;
    }
    let (seq, _) = read_tlv(t.value).ok()?;
    let mut out = TicketSummary::default();
    for (n, f) in sequence_fields(&seq) {
        match n {
            0 => out.tkt_vno = der_int(&f),
            1 => out.realm = kerberos_string(&f),
            2 => out.sname = Some(principal(&f, limits)),
            3 => out.enc_part = Some(enc_part(&f)),
            _ => {}
        }
    }
    Some(out)
}

fn ap_req(t: &Tlv<'_>, limits: &Limits) -> ApReqSummary {
    let mut out = ApReqSummary::default();
    let Ok((seq, _)) = read_tlv(t.value) else {
        return out;
    };
    for (n, f) in sequence_fields(&seq) {
        match n {
            0 => out.pvno = der_int(&f),
            1 => out.msg_type = der_int(&f),
            2 if f.tag == TAG_BIT_STRING => out.ap_options = Some(HexBytes(f.value.to_vec())),
            3 => out.ticket = ticket(&f, limits),
            4 => out.authenticator = Some(enc_part(&f)),
            _ => {}
        }
    }
    out
}

/// Decodes a Kerberos token (GSS-framed or bare). Fails when `token` is not one.
pub fn parse_kerberos_token(token: &[u8], limits: &Limits) -> Result<KerberosToken, NtlmError> {
    let err = |m: &str| NtlmError::UnsupportedMechanism(format!("not a Kerberos token: {m}"));
    let (mech, tok_id, body) = match token.first() {
        Some(&TAG_GSS_INITIAL) => {
            let (outer, _) = read_tlv(token)?;
            let (oid, rest) = read_tlv(outer.value)?;
            let mech = Oid(oid.value.to_vec());
            if oid.tag != TAG_OID || !is_kerberos_oid(&mech) {
                return Err(err("GSS mechanism is not Kerberos"));
            }
            let tok_id = rest.get(..2).map(|t| HexBytes(t.to_vec()));
            (Some(mech), tok_id, rest.get(2..).unwrap_or_default())
        }
        Some(_) => (None, None, token),
        None => return Err(err("empty")),
    };
    let (msg, _) = read_tlv(body)?;
    let kind = match (tok_id.as_ref().map(|t| t.0.as_slice()), msg.tag) {
        (Some([0x04, 0x00]), _) => KerberosMessageKind::TgtReq,
        (_, TAG_AP_REQ) => KerberosMessageKind::ApReq,
        (_, TAG_AP_REP) => KerberosMessageKind::ApRep,
        (_, TAG_KRB_ERROR) => KerberosMessageKind::KrbError,
        _ if mech.is_none() => return Err(err("unknown message")),
        _ => KerberosMessageKind::Other,
    };
    let ap = (kind == KerberosMessageKind::ApReq).then(|| ap_req(&msg, limits));
    Ok(KerberosToken {
        mech,
        tok_id,
        kind,
        message_tag: msg.tag,
        ap_req: ap,
    })
}
