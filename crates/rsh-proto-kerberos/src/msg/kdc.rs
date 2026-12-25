//! KDC exchanges: KDC-REQ, KDC-REP, tickets and their encrypted parts (RFC 4120 §5.3–5.4).

use serde::Serialize;

use super::types::*;
use crate::der::{self, DecodeError, Decoder, Deviation, RawField, Tag, Tlv};
use crate::time::KerberosTime;

/// Application tag numbers.
pub mod app {
    /// Ticket.
    pub const TICKET: u32 = 1;
    /// Authenticator.
    pub const AUTHENTICATOR: u32 = 2;
    /// EncTicketPart.
    pub const ENC_TICKET_PART: u32 = 3;
    /// AS-REQ.
    pub const AS_REQ: u32 = 10;
    /// AS-REP.
    pub const AS_REP: u32 = 11;
    /// TGS-REQ.
    pub const TGS_REQ: u32 = 12;
    /// TGS-REP.
    pub const TGS_REP: u32 = 13;
    /// AP-REQ.
    pub const AP_REQ: u32 = 14;
    /// AP-REP.
    pub const AP_REP: u32 = 15;
    /// KRB-SAFE.
    pub const KRB_SAFE: u32 = 20;
    /// KRB-PRIV.
    pub const KRB_PRIV: u32 = 21;
    /// KRB-CRED.
    pub const KRB_CRED: u32 = 22;
    /// EncASRepPart.
    pub const ENC_AS_REP_PART: u32 = 25;
    /// EncTGSRepPart.
    pub const ENC_TGS_REP_PART: u32 = 26;
    /// EncAPRepPart.
    pub const ENC_AP_REP_PART: u32 = 27;
    /// EncKrbPrivPart.
    pub const ENC_KRB_PRIV_PART: u32 = 28;
    /// KRB-ERROR.
    pub const KRB_ERROR: u32 = 30;
}

/// Reads `[APPLICATION n] inner` and returns the inner TLV.
pub(crate) fn unwrap_app<'a>(
    dec: &mut Decoder<'_>,
    tlv: &Tlv<'a>,
    n: u32,
    depth: u32,
    at: &'static str,
) -> Result<Tlv<'a>, DecodeError> {
    if tlv.tag != Tag::application(n) {
        return Err(DecodeError::Malformed("unexpected application tag"));
    }
    dec.inner(tlv, depth, at)
}

/// Checks pvno and msg-type against what the application tag implies.
pub(crate) fn check_header(
    dec: &mut Decoder<'_>,
    pvno: i64,
    msg_type: i64,
    expected: u32,
    at: &'static str,
) -> Result<(), DecodeError> {
    if pvno != 5 {
        dec.deviation(Deviation::BadPvno, at)?;
    }
    if msg_type != i64::from(expected) {
        dec.deviation(Deviation::MsgTypeMismatch, at)?;
    }
    Ok(())
}

/// Ticket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Ticket {
    /// tkt-vno.
    pub tkt_vno: i64,
    /// realm.
    pub realm: KString,
    /// sname.
    pub sname: PrincipalName,
    /// enc-part.
    pub enc_part: EncryptedData,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl Ticket {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            app::TICKET,
            &der::explicit_sequence(
                &[
                    (0, Some(der::integer(self.tkt_vno))),
                    (1, Some(self.realm.encode())),
                    (2, Some(self.sname.encode())),
                    (3, Some(self.enc_part.encode())),
                ],
                &self.extra,
            ),
        )
    }

    /// Decodes a Ticket.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>, depth: u32) -> Result<Self, DecodeError> {
        const AT: &str = "Ticket";
        let inner = unwrap_app(dec, tlv, app::TICKET, depth, AT)?;
        let f = dec.fields(&inner, depth + 1, AT, &[0, 1, 2, 3])?;
        let tkt_vno = dec.integer(&f.req(0)?, AT)?;
        if tkt_vno != 5 {
            dec.deviation(Deviation::BadPvno, AT)?;
        }
        Ok(Self {
            tkt_vno,
            realm: KString::decode(dec, &f.req(1)?, AT)?,
            sname: PrincipalName::decode(dec, &f.req(2)?, depth + 3)?,
            enc_part: EncryptedData::decode(dec, &f.req(3)?, depth + 3)?,
            extra: f.extra,
        })
    }
}

/// EncTicketPart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EncTicketPart {
    /// flags.
    pub flags: KerberosFlags,
    /// key.
    pub key: EncryptionKey,
    /// crealm.
    pub crealm: KString,
    /// cname.
    pub cname: PrincipalName,
    /// transited.
    pub transited: TransitedEncoding,
    /// authtime.
    pub authtime: KerberosTime,
    /// starttime.
    pub starttime: Option<KerberosTime>,
    /// endtime.
    pub endtime: KerberosTime,
    /// renew-till.
    pub renew_till: Option<KerberosTime>,
    /// caddr.
    pub caddr: Option<Vec<HostAddress>>,
    /// authorization-data.
    pub authorization_data: Option<Vec<AuthDataEntry>>,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl EncTicketPart {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            app::ENC_TICKET_PART,
            &der::explicit_sequence(
                &[
                    (0, Some(self.flags.encode())),
                    (1, Some(self.key.encode())),
                    (2, Some(self.crealm.encode())),
                    (3, Some(self.cname.encode())),
                    (4, Some(self.transited.encode())),
                    (5, Some(self.authtime.encode())),
                    (6, self.starttime.as_ref().map(KerberosTime::encode)),
                    (7, Some(self.endtime.encode())),
                    (8, self.renew_till.as_ref().map(KerberosTime::encode)),
                    (9, self.caddr.as_deref().map(encode_addresses)),
                    (10, self.authorization_data.as_deref().map(encode_auth_data)),
                ],
                &self.extra,
            ),
        )
    }

    /// Decodes an EncTicketPart.
    pub fn decode(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Self, DecodeError> {
        const AT: &str = "EncTicketPart";
        let tlv = dec.single(bytes, 0, AT)?;
        let inner = unwrap_app(dec, &tlv, app::ENC_TICKET_PART, 0, AT)?;
        let f = dec.fields(&inner, 1, AT, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10])?;
        Ok(Self {
            flags: KerberosFlags::decode(dec, &f.req(0)?, AT)?,
            key: EncryptionKey::decode(dec, &f.req(1)?, 3)?,
            crealm: KString::decode(dec, &f.req(2)?, AT)?,
            cname: PrincipalName::decode(dec, &f.req(3)?, 3)?,
            transited: TransitedEncoding::decode(dec, &f.req(4)?, 3)?,
            authtime: KerberosTime::decode(dec, &f.req(5)?, AT)?,
            starttime: f
                .get(6)
                .map(|t| KerberosTime::decode(dec, &t, AT))
                .transpose()?,
            endtime: KerberosTime::decode(dec, &f.req(7)?, AT)?,
            renew_till: f
                .get(8)
                .map(|t| KerberosTime::decode(dec, &t, AT))
                .transpose()?,
            caddr: f
                .get(9)
                .map(|t| decode_addresses(dec, &t, 3, AT))
                .transpose()?,
            authorization_data: f
                .get(10)
                .map(|t| decode_auth_data(dec, &t, 3))
                .transpose()?,
            extra: f.extra,
        })
    }
}

/// KDC-REQ-BODY.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KdcReqBody {
    /// kdc-options.
    pub kdc_options: KerberosFlags,
    /// cname.
    pub cname: Option<PrincipalName>,
    /// realm.
    pub realm: KString,
    /// sname.
    pub sname: Option<PrincipalName>,
    /// from.
    pub from: Option<KerberosTime>,
    /// till.
    pub till: KerberosTime,
    /// rtime.
    pub rtime: Option<KerberosTime>,
    /// nonce.
    pub nonce: u32,
    /// etype, in the client's preference order.
    pub etypes: Vec<i32>,
    /// addresses.
    pub addresses: Option<Vec<HostAddress>>,
    /// enc-authorization-data.
    pub enc_authorization_data: Option<EncryptedData>,
    /// additional-tickets.
    pub additional_tickets: Option<Vec<Ticket>>,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
    /// The SEQUENCE as received (input of the TGS-REQ body checksum).
    #[serde(skip)]
    pub raw: Vec<u8>,
}

impl KdcReqBody {
    /// DER element (canonical; equal to `raw` for DER input).
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(self.kdc_options.encode())),
                (1, self.cname.as_ref().map(PrincipalName::encode)),
                (2, Some(self.realm.encode())),
                (3, self.sname.as_ref().map(PrincipalName::encode)),
                (4, self.from.as_ref().map(KerberosTime::encode)),
                (5, Some(self.till.encode())),
                (6, self.rtime.as_ref().map(KerberosTime::encode)),
                (7, Some(der::integer(i64::from(self.nonce)))),
                (8, Some(encode_int32_list(&self.etypes))),
                (9, self.addresses.as_deref().map(encode_addresses)),
                (
                    10,
                    self.enc_authorization_data
                        .as_ref()
                        .map(EncryptedData::encode),
                ),
                (
                    11,
                    self.additional_tickets
                        .as_ref()
                        .map(|t| der::sequence_of(t.iter().map(Ticket::encode))),
                ),
            ],
            &self.extra,
        )
    }

    /// Decodes a KDC-REQ-BODY.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>, depth: u32) -> Result<Self, DecodeError> {
        const AT: &str = "KDC-REQ-BODY";
        let f = dec.fields(tlv, depth, AT, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])?;
        let etypes = decode_int32_list(dec, &f.req(8)?, depth + 2, AT)?;
        if etypes.is_empty() {
            dec.deviation(Deviation::EmptySequence, AT)?;
        }
        let additional_tickets = match f.get(11) {
            None => None,
            Some(t) => {
                let list = dec.sequence_of(&t, depth + 2, AT)?;
                if list.is_empty() {
                    dec.deviation(Deviation::EmptySequence, AT)?;
                }
                let mut v = Vec::with_capacity(list.len());
                for t in &list {
                    v.push(Ticket::decode(dec, t, depth + 3)?);
                }
                Some(v)
            }
        };
        Ok(Self {
            kdc_options: KerberosFlags::decode(dec, &f.req(0)?, AT)?,
            cname: f
                .get(1)
                .map(|t| PrincipalName::decode(dec, &t, depth + 2))
                .transpose()?,
            realm: KString::decode(dec, &f.req(2)?, AT)?,
            sname: f
                .get(3)
                .map(|t| PrincipalName::decode(dec, &t, depth + 2))
                .transpose()?,
            from: f
                .get(4)
                .map(|t| KerberosTime::decode(dec, &t, AT))
                .transpose()?,
            till: KerberosTime::decode(dec, &f.req(5)?, AT)?,
            rtime: f
                .get(6)
                .map(|t| KerberosTime::decode(dec, &t, AT))
                .transpose()?,
            nonce: dec.nonce(&f.req(7)?, AT)?,
            etypes,
            addresses: f
                .get(9)
                .map(|t| decode_addresses(dec, &t, depth + 2, AT))
                .transpose()?,
            enc_authorization_data: f
                .get(10)
                .map(|t| EncryptedData::decode(dec, &t, depth + 2))
                .transpose()?,
            additional_tickets,
            extra: f.extra,
            raw: tlv.raw.to_vec(),
        })
    }
}

/// KDC-REQ (AS-REQ or TGS-REQ).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KdcReq {
    /// [`app::AS_REQ`] or [`app::TGS_REQ`].
    pub app_tag: u32,
    /// pvno.
    pub pvno: i64,
    /// msg-type.
    pub msg_type: i64,
    /// padata.
    pub padata: Option<Vec<PaData>>,
    /// req-body.
    pub body: KdcReqBody,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl KdcReq {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            self.app_tag,
            &der::explicit_sequence(
                &[
                    (1, Some(der::integer(self.pvno))),
                    (2, Some(der::integer(self.msg_type))),
                    (3, self.padata.as_deref().map(encode_padata)),
                    (4, Some(self.body.encode())),
                ],
                &self.extra,
            ),
        )
    }

    /// Decodes an AS-REQ or TGS-REQ element.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>) -> Result<Self, DecodeError> {
        const AT: &str = "KDC-REQ";
        let app_tag = tlv.tag.number;
        if tlv.tag.class != der::CLASS_APPLICATION
            || !(app_tag == app::AS_REQ || app_tag == app::TGS_REQ)
        {
            return Err(DecodeError::Malformed("not a KDC-REQ"));
        }
        let inner = dec.inner(tlv, 0, AT)?;
        let f = dec.fields(&inner, 1, AT, &[1, 2, 3, 4])?;
        let pvno = dec.integer(&f.req(1)?, AT)?;
        let msg_type = dec.integer(&f.req(2)?, AT)?;
        check_header(dec, pvno, msg_type, app_tag, AT)?;
        let padata = f
            .get(3)
            .map(|t| decode_padata(dec, &t, 3, AT))
            .transpose()?;
        let body = KdcReqBody::decode(dec, &f.req(4)?, 3)?;
        Ok(Self {
            app_tag,
            pvno,
            msg_type,
            padata,
            body,
            extra: f.extra,
        })
    }

    /// The first PA-DATA of type `t`.
    pub fn padata_of(&self, t: i32) -> Option<&PaData> {
        self.padata.as_ref()?.iter().find(|p| p.padata_type == t)
    }

    /// PA-DATA types in the order received.
    pub fn padata_types(&self) -> Vec<i32> {
        self.padata
            .as_ref()
            .map(|p| p.iter().map(|d| d.padata_type).collect())
            .unwrap_or_default()
    }
}

/// KDC-REP (AS-REP or TGS-REP).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KdcRep {
    /// [`app::AS_REP`] or [`app::TGS_REP`].
    pub app_tag: u32,
    /// pvno.
    pub pvno: i64,
    /// msg-type.
    pub msg_type: i64,
    /// padata.
    pub padata: Option<Vec<PaData>>,
    /// crealm.
    pub crealm: KString,
    /// cname.
    pub cname: PrincipalName,
    /// ticket.
    pub ticket: Ticket,
    /// enc-part.
    pub enc_part: EncryptedData,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl KdcRep {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            self.app_tag,
            &der::explicit_sequence(
                &[
                    (0, Some(der::integer(self.pvno))),
                    (1, Some(der::integer(self.msg_type))),
                    (2, self.padata.as_deref().map(encode_padata)),
                    (3, Some(self.crealm.encode())),
                    (4, Some(self.cname.encode())),
                    (5, Some(self.ticket.encode())),
                    (6, Some(self.enc_part.encode())),
                ],
                &self.extra,
            ),
        )
    }

    /// Decodes an AS-REP or TGS-REP element.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>) -> Result<Self, DecodeError> {
        const AT: &str = "KDC-REP";
        let app_tag = tlv.tag.number;
        if tlv.tag.class != der::CLASS_APPLICATION
            || !(app_tag == app::AS_REP || app_tag == app::TGS_REP)
        {
            return Err(DecodeError::Malformed("not a KDC-REP"));
        }
        let inner = dec.inner(tlv, 0, AT)?;
        let f = dec.fields(&inner, 1, AT, &[0, 1, 2, 3, 4, 5, 6])?;
        let pvno = dec.integer(&f.req(0)?, AT)?;
        let msg_type = dec.integer(&f.req(1)?, AT)?;
        check_header(dec, pvno, msg_type, app_tag, AT)?;
        Ok(Self {
            app_tag,
            pvno,
            msg_type,
            padata: f
                .get(2)
                .map(|t| decode_padata(dec, &t, 3, AT))
                .transpose()?,
            crealm: KString::decode(dec, &f.req(3)?, AT)?,
            cname: PrincipalName::decode(dec, &f.req(4)?, 3)?,
            ticket: Ticket::decode(dec, &f.req(5)?, 3)?,
            enc_part: EncryptedData::decode(dec, &f.req(6)?, 3)?,
            extra: f.extra,
        })
    }
}

/// EncKDCRepPart (EncASRepPart or EncTGSRepPart).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EncKdcRepPart {
    /// [`app::ENC_AS_REP_PART`] or [`app::ENC_TGS_REP_PART`].
    pub app_tag: u32,
    /// key.
    pub key: EncryptionKey,
    /// last-req.
    pub last_req: Vec<LastReqEntry>,
    /// nonce.
    pub nonce: u32,
    /// key-expiration.
    pub key_expiration: Option<KerberosTime>,
    /// flags.
    pub flags: KerberosFlags,
    /// authtime.
    pub authtime: KerberosTime,
    /// starttime.
    pub starttime: Option<KerberosTime>,
    /// endtime.
    pub endtime: KerberosTime,
    /// renew-till.
    pub renew_till: Option<KerberosTime>,
    /// srealm.
    pub srealm: KString,
    /// sname.
    pub sname: PrincipalName,
    /// caddr.
    pub caddr: Option<Vec<HostAddress>>,
    /// encrypted-pa-data (RFC 6806 §11).
    pub encrypted_pa_data: Option<Vec<PaData>>,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

/// The INTEGER of a nonce: unsigned, or the same 32 bits read as signed.
pub(crate) fn nonce_integer(nonce: u32, signed: bool) -> Vec<u8> {
    let v = if signed {
        i64::from(i32::from_ne_bytes(nonce.to_ne_bytes()))
    } else {
        i64::from(nonce)
    };
    der::integer(v)
}

impl EncKdcRepPart {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(false)
    }

    /// DER element; `signed_nonce` writes a nonce above 2³¹−1 as the negative number it came
    /// as.
    pub fn encode_with(&self, signed_nonce: bool) -> Vec<u8> {
        der::application(
            self.app_tag,
            &der::explicit_sequence(
                &[
                    (0, Some(self.key.encode())),
                    (1, Some(encode_last_req(&self.last_req))),
                    (2, Some(nonce_integer(self.nonce, signed_nonce))),
                    (3, self.key_expiration.as_ref().map(KerberosTime::encode)),
                    (4, Some(self.flags.encode())),
                    (5, Some(self.authtime.encode())),
                    (6, self.starttime.as_ref().map(KerberosTime::encode)),
                    (7, Some(self.endtime.encode())),
                    (8, self.renew_till.as_ref().map(KerberosTime::encode)),
                    (9, Some(self.srealm.encode())),
                    (10, Some(self.sname.encode())),
                    (11, self.caddr.as_deref().map(encode_addresses)),
                    (12, self.encrypted_pa_data.as_deref().map(encode_padata)),
                ],
                &self.extra,
            ),
        )
    }

    /// Decodes an EncASRepPart or EncTGSRepPart.
    pub fn decode(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Self, DecodeError> {
        const AT: &str = "EncKDCRepPart";
        let tlv = dec.single(bytes, 0, AT)?;
        let app_tag = tlv.tag.number;
        if tlv.tag.class != der::CLASS_APPLICATION
            || !(app_tag == app::ENC_AS_REP_PART || app_tag == app::ENC_TGS_REP_PART)
        {
            return Err(DecodeError::Malformed("not an EncKDCRepPart"));
        }
        let inner = dec.inner(&tlv, 0, AT)?;
        let f = dec.fields(&inner, 1, AT, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])?;
        Ok(Self {
            app_tag,
            key: EncryptionKey::decode(dec, &f.req(0)?, 3)?,
            last_req: decode_last_req(dec, &f.req(1)?, 3)?,
            nonce: dec.uint32(&f.req(2)?, AT)?,
            key_expiration: f
                .get(3)
                .map(|t| KerberosTime::decode(dec, &t, AT))
                .transpose()?,
            flags: KerberosFlags::decode(dec, &f.req(4)?, AT)?,
            authtime: KerberosTime::decode(dec, &f.req(5)?, AT)?,
            starttime: f
                .get(6)
                .map(|t| KerberosTime::decode(dec, &t, AT))
                .transpose()?,
            endtime: KerberosTime::decode(dec, &f.req(7)?, AT)?,
            renew_till: f
                .get(8)
                .map(|t| KerberosTime::decode(dec, &t, AT))
                .transpose()?,
            srealm: KString::decode(dec, &f.req(9)?, AT)?,
            sname: PrincipalName::decode(dec, &f.req(10)?, 3)?,
            caddr: f
                .get(11)
                .map(|t| decode_addresses(dec, &t, 3, AT))
                .transpose()?,
            encrypted_pa_data: f
                .get(12)
                .map(|t| decode_padata(dec, &t, 3, AT))
                .transpose()?,
            extra: f.extra,
        })
    }
}
