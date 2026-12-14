//! Minimal DER and SPNEGO (RFC 4178, MS-SPNG): NegTokenInit, NegTokenInit2 and NegTokenResp.
//!
//! Only definite-length, single-byte-tag DER is decoded; anything else is rejected without
//! panicking. Decoding is bounded by the input length and a mechanism-count limit.

use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::NtlmError;
use crate::messages::{Anomaly, AnomalyKind};
use crate::persona::SpnegoPersona;
use crate::wire::hex_serde;

/// Well-known mechanism OIDs.
pub mod oids {
    /// SPNEGO itself.
    pub const SPNEGO: &str = "1.3.6.1.5.5.2";
    /// NTLMSSP.
    pub const NTLMSSP: &str = "1.3.6.1.4.1.311.2.2.10";
    /// Kerberos 5.
    pub const KRB5: &str = "1.2.840.113554.1.2.2";
    /// Kerberos 5 with the legacy Microsoft OID.
    pub const MS_KRB5: &str = "1.2.840.48018.1.2.2";
    /// Kerberos 5 user-to-user.
    pub const KRB5_U2U: &str = "1.2.840.113554.1.2.2.3";
    /// NEGOEX.
    pub const NEGOEX: &str = "1.3.6.1.4.1.311.2.2.30";
}

/// An object identifier, kept in its DER content encoding.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Oid(pub Vec<u8>);

impl Oid {
    /// Encodes a dotted OID.
    pub fn from_dotted(s: &str) -> Result<Self, String> {
        let arcs: Vec<u64> = s
            .split('.')
            .map(|a| {
                a.parse::<u64>()
                    .map_err(|e| format!("invalid OID {s:?}: {e}"))
            })
            .collect::<Result<_, _>>()?;
        let (first, second) = match (arcs.first(), arcs.get(1)) {
            (Some(&f), Some(&s2)) if f <= 2 && (f == 2 || s2 < 40) => (f, s2),
            _ => return Err(format!("invalid OID {s:?}")),
        };
        let lead = first
            .checked_mul(40)
            .and_then(|v| v.checked_add(second))
            .ok_or_else(|| format!("invalid OID {s:?}"))?;
        let mut out = Vec::new();
        for arc in std::iter::once(lead).chain(arcs.iter().skip(2).copied()) {
            let mut groups = vec![(arc & 0x7f) as u8];
            let mut rest = arc >> 7;
            while rest > 0 {
                groups.push(((rest & 0x7f) as u8) | 0x80);
                rest >>= 7;
            }
            out.extend(groups.iter().rev());
        }
        Ok(Self(out))
    }

    /// Dotted form; `None` when the encoding is not a valid OID.
    pub fn to_dotted(&self) -> Option<String> {
        let mut arcs: Vec<u64> = Vec::new();
        let mut cur: u64 = 0;
        let mut in_arc = false;
        for &b in &self.0 {
            if cur > (u64::MAX >> 7) {
                return None;
            }
            cur = (cur << 7) | u64::from(b & 0x7f);
            in_arc = true;
            if b & 0x80 == 0 {
                arcs.push(cur);
                cur = 0;
                in_arc = false;
            }
        }
        if in_arc || arcs.is_empty() {
            return None;
        }
        let lead = arcs.first().copied()?;
        let (a, b) = if lead < 40 {
            (0, lead)
        } else if lead < 80 {
            (1, lead - 40)
        } else {
            (2, lead - 80)
        };
        let mut s = format!("{a}.{b}");
        for arc in arcs.iter().skip(1) {
            s.push('.');
            s.push_str(&arc.to_string());
        }
        Some(s)
    }

    /// True when this is the OID `dotted`.
    pub fn is(&self, dotted: &str) -> bool {
        Oid::from_dotted(dotted).is_ok_and(|o| o == *self)
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_dotted() {
            Some(d) => write!(f, "Oid({d})"),
            None => write!(f, "Oid(invalid {})", crate::wire::hex(&self.0)),
        }
    }
}

impl Serialize for Oid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.to_dotted() {
            Some(d) => serializer.serialize_str(&d),
            None => serializer.serialize_str(&format!("invalid:{}", crate::wire::hex(&self.0))),
        }
    }
}

impl<'de> Deserialize<'de> for Oid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Oid::from_dotted(&s).map_err(D::Error::custom)
    }
}

/// SPNEGO `negState`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NegState {
    AcceptCompleted,
    AcceptIncomplete,
    Reject,
    RequestMic,
}

impl NegState {
    /// The ENUMERATED value.
    pub fn value(self) -> u8 {
        match self {
            Self::AcceptCompleted => 0,
            Self::AcceptIncomplete => 1,
            Self::Reject => 2,
            Self::RequestMic => 3,
        }
    }

    /// From the ENUMERATED value.
    pub fn from_value(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::AcceptCompleted),
            1 => Some(Self::AcceptIncomplete),
            2 => Some(Self::Reject),
            3 => Some(Self::RequestMic),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// DER primitives
// ---------------------------------------------------------------------------------------------

/// One decoded TLV.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    /// The whole TLV, header included.
    pub raw: &'a [u8],
}

fn der_err(m: impl Into<String>) -> NtlmError {
    NtlmError::Spnego(m.into())
}

/// Decodes one TLV from the front of `input`; returns it and the rest.
pub(crate) fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), NtlmError> {
    let tag = *input.first().ok_or_else(|| der_err("empty input"))?;
    if tag & 0x1f == 0x1f {
        return Err(der_err("multi-byte tags are not supported"));
    }
    let first = *input.get(1).ok_or_else(|| der_err("missing length"))?;
    let (len, hdr) = if first < 0x80 {
        (usize::from(first), 2usize)
    } else if first == 0x80 {
        return Err(der_err("indefinite length is not DER"));
    } else {
        let n = usize::from(first & 0x7f);
        if n > 4 {
            return Err(der_err("length of length too large"));
        }
        let bytes = input
            .get(2..2 + n)
            .ok_or_else(|| der_err("truncated length"))?;
        let len = bytes
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, 2 + n)
    };
    let end = hdr
        .checked_add(len)
        .ok_or_else(|| der_err("length overflow"))?;
    let raw = input
        .get(..end)
        .ok_or_else(|| der_err(format!("TLV 0x{tag:02x} of {len} bytes is truncated")))?;
    let value = raw.get(hdr..).unwrap_or_default();
    let rest = input.get(end..).unwrap_or_default();
    Ok((Tlv { tag, value, raw }, rest))
}

/// Decodes exactly one TLV with the expected tag; trailing bytes are an error.
fn read_only<'a>(input: &'a [u8], tag: u8, what: &str) -> Result<Tlv<'a>, NtlmError> {
    let (tlv, rest) = read_tlv(input)?;
    if tlv.tag != tag {
        return Err(der_err(format!(
            "{what}: expected tag 0x{tag:02x}, got 0x{:02x}",
            tlv.tag
        )));
    }
    if !rest.is_empty() {
        return Err(der_err(format!("{what}: {} trailing bytes", rest.len())));
    }
    Ok(tlv)
}

/// Appends a TLV with a minimal-length header.
pub(crate) fn write_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = (len as u64).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        let sig = bytes.get(skip..).unwrap_or_default();
        out.push(0x80 | sig.len() as u8);
        out.extend_from_slice(sig);
    }
    out.extend_from_slice(value);
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len().saturating_add(6));
    write_tlv(&mut out, tag, value);
    out
}

const TAG_SEQUENCE: u8 = 0x30;
const TAG_OID: u8 = 0x06;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_ENUMERATED: u8 = 0x0a;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_GENERAL_STRING: u8 = 0x1b;
const TAG_GSS_INITIAL: u8 = 0x60;
const CTX0: u8 = 0xa0;
const CTX1: u8 = 0xa1;
const CTX2: u8 = 0xa2;
const CTX3: u8 = 0xa3;
const CTX4: u8 = 0xa4;

// ---------------------------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------------------------

/// `NegHints` of MS-SPNG NegTokenInit2.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegHints {
    pub hint_name: Option<String>,
    #[serde(default)]
    pub hint_address: Option<Vec<u8>>,
}

/// A decoded NegTokenInit (or NegTokenInit2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegTokenInit {
    /// Offered mechanisms, in preference order.
    pub mech_types: Vec<Oid>,
    /// The DER `MechTypeList` exactly as sent: what a mechListMIC covers.
    #[serde(with = "hex_serde")]
    pub mech_types_raw: Vec<u8>,
    /// `reqFlags` BIT STRING content, as sent.
    #[serde(default)]
    pub req_flags: Option<Vec<u8>>,
    /// The optimistic token for the first mechanism.
    #[serde(default)]
    pub mech_token: Option<Vec<u8>>,
    /// `negHints` (NegTokenInit2 only).
    #[serde(default)]
    pub neg_hints: Option<NegHints>,
    #[serde(default)]
    pub mech_list_mic: Option<Vec<u8>>,
    /// True when wrapped in the GSS-API `[APPLICATION 0]` header.
    pub gss_wrapped: bool,
}

/// A decoded NegTokenResp.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegTokenResp {
    /// Raw `negState` value (0–3 are defined).
    pub neg_state: Option<u8>,
    pub supported_mech: Option<Oid>,
    pub response_token: Option<Vec<u8>>,
    pub mech_list_mic: Option<Vec<u8>>,
}

/// A decoded SPNEGO `NegotiationToken`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NegotiationToken {
    Init(NegTokenInit),
    Resp(NegTokenResp),
}

fn octets(t: &Tlv<'_>, what: &str) -> Result<Vec<u8>, NtlmError> {
    Ok(read_only(t.value, TAG_OCTET_STRING, what)?.value.to_vec())
}

fn parse_mech_list(
    t: &Tlv<'_>,
    max: usize,
    anomalies: &mut Vec<Anomaly>,
) -> Result<(Vec<Oid>, Vec<u8>), NtlmError> {
    let seq = read_only(t.value, TAG_SEQUENCE, "mechTypes")?;
    let mut mechs = Vec::new();
    let mut rest = seq.value;
    while !rest.is_empty() {
        let (oid, r) = read_tlv(rest)?;
        rest = r;
        if oid.tag != TAG_OID {
            return Err(der_err("mechTypes contains a non-OID"));
        }
        if mechs.len() >= max {
            anomalies.push(Anomaly::new(
                AnomalyKind::MalformedSpnego,
                format!("more than {max} mechanisms; the rest was ignored"),
            ));
            break;
        }
        mechs.push(Oid(oid.value.to_vec()));
    }
    Ok((mechs, seq.raw.to_vec()))
}

fn parse_hints(t: &Tlv<'_>) -> Result<NegHints, NtlmError> {
    let seq = read_only(t.value, TAG_SEQUENCE, "negHints")?;
    let mut hints = NegHints::default();
    let mut rest = seq.value;
    while !rest.is_empty() {
        let (f, r) = read_tlv(rest)?;
        rest = r;
        match f.tag {
            CTX0 => {
                let (s, _) = read_tlv(f.value)?;
                hints.hint_name = Some(String::from_utf8_lossy(s.value).into_owned());
            }
            CTX1 => hints.hint_address = Some(octets(&f, "hintAddress")?),
            _ => {}
        }
    }
    Ok(hints)
}

fn parse_init_body(
    body: &[u8],
    max_mechs: usize,
    anomalies: &mut Vec<Anomaly>,
) -> Result<NegTokenInit, NtlmError> {
    let seq = read_only(body, TAG_SEQUENCE, "NegTokenInit")?;
    let mut out = NegTokenInit::default();
    let mut rest = seq.value;
    while !rest.is_empty() {
        let (f, r) = read_tlv(rest)?;
        rest = r;
        match f.tag {
            CTX0 => {
                let (m, raw) = parse_mech_list(&f, max_mechs, anomalies)?;
                out.mech_types = m;
                out.mech_types_raw = raw;
            }
            CTX1 => {
                let bits = read_only(f.value, TAG_BIT_STRING, "reqFlags")?;
                out.req_flags = Some(bits.value.to_vec());
            }
            CTX2 => out.mech_token = Some(octets(&f, "mechToken")?),
            // [3] is mechListMIC in RFC 4178 and negHints in NegTokenInit2.
            CTX3 => match f.value.first() {
                Some(&TAG_SEQUENCE) => out.neg_hints = Some(parse_hints(&f)?),
                _ => out.mech_list_mic = Some(octets(&f, "mechListMIC")?),
            },
            CTX4 => out.mech_list_mic = Some(octets(&f, "mechListMIC")?),
            other => anomalies.push(Anomaly::new(
                AnomalyKind::UnknownSpnegoField,
                format!("NegTokenInit field 0x{other:02x}"),
            )),
        }
    }
    Ok(out)
}

fn parse_resp_body(body: &[u8], anomalies: &mut Vec<Anomaly>) -> Result<NegTokenResp, NtlmError> {
    let seq = read_only(body, TAG_SEQUENCE, "NegTokenResp")?;
    let mut out = NegTokenResp::default();
    let mut rest = seq.value;
    while !rest.is_empty() {
        let (f, r) = read_tlv(rest)?;
        rest = r;
        match f.tag {
            CTX0 => {
                let e = read_only(f.value, TAG_ENUMERATED, "negState")?;
                out.neg_state = match e.value {
                    [v] => Some(*v),
                    _ => return Err(der_err("negState is not a one-byte ENUMERATED")),
                };
            }
            CTX1 => {
                let o = read_only(f.value, TAG_OID, "supportedMech")?;
                out.supported_mech = Some(Oid(o.value.to_vec()));
            }
            CTX2 => out.response_token = Some(octets(&f, "responseToken")?),
            CTX3 => out.mech_list_mic = Some(octets(&f, "mechListMIC")?),
            other => anomalies.push(Anomaly::new(
                AnomalyKind::UnknownSpnegoField,
                format!("NegTokenResp field 0x{other:02x}"),
            )),
        }
    }
    Ok(out)
}

/// Decodes an SPNEGO token: a GSS-wrapped or bare NegTokenInit, or a NegTokenResp.
pub fn parse_token(
    token: &[u8],
    max_mechs: usize,
    anomalies: &mut Vec<Anomaly>,
) -> Result<NegotiationToken, NtlmError> {
    let outer = read_only(token, token.first().copied().unwrap_or(0), "token")?;
    match outer.tag {
        TAG_GSS_INITIAL => {
            let (oid, rest) = read_tlv(outer.value)?;
            if oid.tag != TAG_OID || !Oid(oid.value.to_vec()).is(oids::SPNEGO) {
                return Err(der_err("GSS token is not SPNEGO"));
            }
            let inner = read_only(rest, CTX0, "NegTokenInit")?;
            let mut init = parse_init_body(inner.value, max_mechs, anomalies)?;
            init.gss_wrapped = true;
            Ok(NegotiationToken::Init(init))
        }
        CTX0 => Ok(NegotiationToken::Init(parse_init_body(
            outer.value,
            max_mechs,
            anomalies,
        )?)),
        CTX1 => Ok(NegotiationToken::Resp(parse_resp_body(
            outer.value,
            anomalies,
        )?)),
        other => Err(der_err(format!("unknown token tag 0x{other:02x}"))),
    }
}

/// Encodes a NegTokenResp. Fields are written in tag order and omitted when `None`.
pub fn encode_neg_token_resp(resp: &NegTokenResp) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(s) = resp.neg_state {
        body.extend(tlv(CTX0, &tlv(TAG_ENUMERATED, &[s])));
    }
    if let Some(m) = &resp.supported_mech {
        body.extend(tlv(CTX1, &tlv(TAG_OID, &m.0)));
    }
    if let Some(t) = &resp.response_token {
        body.extend(tlv(CTX2, &tlv(TAG_OCTET_STRING, t)));
    }
    if let Some(m) = &resp.mech_list_mic {
        body.extend(tlv(CTX3, &tlv(TAG_OCTET_STRING, m)));
    }
    tlv(CTX1, &tlv(TAG_SEQUENCE, &body))
}

/// The DER `MechTypeList` for `mechs`.
pub fn encode_mech_type_list(mechs: &[Oid]) -> Vec<u8> {
    let mut list = Vec::new();
    for m in mechs {
        list.extend(tlv(TAG_OID, &m.0));
    }
    tlv(TAG_SEQUENCE, &list)
}

fn gss_wrap_init(body: &[u8]) -> Vec<u8> {
    let spnego = Oid::from_dotted(oids::SPNEGO).unwrap_or(Oid(Vec::new()));
    let mut inner = tlv(TAG_OID, &spnego.0);
    inner.extend(tlv(CTX0, &tlv(TAG_SEQUENCE, body)));
    tlv(TAG_GSS_INITIAL, &inner)
}

/// Encodes a client NegTokenInit (RFC 4178), GSS-wrapped. Used by tests and by engines that
/// play the client role in their own tests.
pub fn encode_neg_token_init(
    mechs: &[Oid],
    mech_token: Option<&[u8]>,
    mech_list_mic: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = tlv(CTX0, &encode_mech_type_list(mechs));
    if let Some(t) = mech_token {
        body.extend(tlv(CTX2, &tlv(TAG_OCTET_STRING, t)));
    }
    if let Some(m) = mech_list_mic {
        body.extend(tlv(CTX3, &tlv(TAG_OCTET_STRING, m)));
    }
    gss_wrap_init(&body)
}

/// The server-initiated NegTokenInit2 an SMB server puts in its NEGOTIATE response, before
/// any client token: the persona's advertised mechanisms and `negHints`.
pub fn neg_token_init2_hint(persona: &SpnegoPersona) -> Result<Vec<u8>, NtlmError> {
    let mechs = persona
        .hint_mechs
        .iter()
        .map(|m| Oid::from_dotted(m).map_err(NtlmError::Encode))
        .collect::<Result<Vec<_>, _>>()?;
    let mut body = tlv(CTX0, &encode_mech_type_list(&mechs));
    if persona.hint_name.is_some() || persona.hint_address.is_some() {
        let mut hints = Vec::new();
        if let Some(n) = &persona.hint_name {
            hints.extend(tlv(CTX0, &tlv(TAG_GENERAL_STRING, n.as_bytes())));
        }
        if let Some(a) = &persona.hint_address {
            hints.extend(tlv(CTX1, &tlv(TAG_OCTET_STRING, &a.0)));
        }
        body.extend(tlv(CTX3, &tlv(TAG_SEQUENCE, &hints)));
    }
    Ok(gss_wrap_init(&body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{hex, unhex};

    #[test]
    fn oid_roundtrip() {
        for s in [
            oids::SPNEGO,
            oids::NTLMSSP,
            oids::KRB5,
            oids::MS_KRB5,
            oids::KRB5_U2U,
            oids::NEGOEX,
        ] {
            let o = Oid::from_dotted(s).unwrap();
            assert_eq!(o.to_dotted().as_deref(), Some(s));
        }
        assert_eq!(
            hex(&Oid::from_dotted(oids::NTLMSSP).unwrap().0),
            "2b0601040182370202 0a".replace(' ', "")
        );
        assert_eq!(
            hex(&Oid::from_dotted(oids::MS_KRB5).unwrap().0),
            "2a864882f712010202"
        );
        assert!(Oid::from_dotted("3.1").is_err());
        assert!(Oid::from_dotted("1.40").is_err());
        assert!(Oid(vec![0x86]).to_dotted().is_none());
    }

    #[test]
    fn der_lengths() {
        let long = vec![7u8; 300];
        let enc = tlv(0x04, &long);
        assert_eq!(&enc[..4], &[0x04, 0x82, 0x01, 0x2c]);
        let (t, rest) = read_tlv(&enc).unwrap();
        assert_eq!(t.value.len(), 300);
        assert!(rest.is_empty());
        assert!(read_tlv(&[0x04, 0x80]).is_err());
        assert!(read_tlv(&[0x04, 0x85, 1, 1, 1, 1, 1]).is_err());
        assert!(read_tlv(&[0x04, 0x84, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(read_tlv(&[0x1f, 0x01, 0x00]).is_err());
        assert!(read_tlv(&unhex("0403aabb").unwrap()).is_err());
    }
}
