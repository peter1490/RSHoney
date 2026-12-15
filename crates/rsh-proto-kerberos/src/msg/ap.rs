//! AP exchange and KRB-PRIV (RFC 4120 §5.5, §5.7).

use serde::Serialize;

use super::kdc::{Ticket, app, check_header, unwrap_app};
use super::types::*;
use crate::der::{self, DecodeError, Decoder, RawField, Tlv};
use crate::time::KerberosTime;

/// AP-REQ.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApReq {
    /// pvno.
    pub pvno: i64,
    /// msg-type.
    pub msg_type: i64,
    /// ap-options.
    pub ap_options: KerberosFlags,
    /// ticket.
    pub ticket: Ticket,
    /// authenticator.
    pub authenticator: EncryptedData,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl ApReq {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            app::AP_REQ,
            &der::explicit_sequence(
                &[
                    (0, Some(der::integer(self.pvno))),
                    (1, Some(der::integer(self.msg_type))),
                    (2, Some(self.ap_options.encode())),
                    (3, Some(self.ticket.encode())),
                    (4, Some(self.authenticator.encode())),
                ],
                &self.extra,
            ),
        )
    }

    /// Decodes an AP-REQ from a complete byte string.
    pub fn decode_bytes(
        dec: &mut Decoder<'_>,
        bytes: &[u8],
        depth: u32,
    ) -> Result<Self, DecodeError> {
        let tlv = dec.single(bytes, depth, "AP-REQ")?;
        Self::decode(dec, &tlv, depth)
    }

    /// Decodes an AP-REQ element.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>, depth: u32) -> Result<Self, DecodeError> {
        const AT: &str = "AP-REQ";
        let inner = unwrap_app(dec, tlv, app::AP_REQ, depth, AT)?;
        let f = dec.fields(&inner, depth + 1, AT, &[0, 1, 2, 3, 4])?;
        let pvno = dec.integer(&f.req(0)?, AT)?;
        let msg_type = dec.integer(&f.req(1)?, AT)?;
        check_header(dec, pvno, msg_type, app::AP_REQ, AT)?;
        Ok(Self {
            pvno,
            msg_type,
            ap_options: KerberosFlags::decode(dec, &f.req(2)?, AT)?,
            ticket: Ticket::decode(dec, &f.req(3)?, depth + 3)?,
            authenticator: EncryptedData::decode(dec, &f.req(4)?, depth + 3)?,
            extra: f.extra,
        })
    }
}

/// Authenticator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Authenticator {
    /// authenticator-vno.
    pub vno: i64,
    /// crealm.
    pub crealm: KString,
    /// cname.
    pub cname: PrincipalName,
    /// cksum.
    pub cksum: Option<Checksum>,
    /// cusec.
    pub cusec: u32,
    /// ctime.
    pub ctime: KerberosTime,
    /// subkey.
    pub subkey: Option<EncryptionKey>,
    /// seq-number.
    pub seq_number: Option<u32>,
    /// authorization-data.
    pub authorization_data: Option<Vec<AuthDataEntry>>,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl Authenticator {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            app::AUTHENTICATOR,
            &der::explicit_sequence(
                &[
                    (0, Some(der::integer(self.vno))),
                    (1, Some(self.crealm.encode())),
                    (2, Some(self.cname.encode())),
                    (3, self.cksum.as_ref().map(Checksum::encode)),
                    (4, Some(der::integer(i64::from(self.cusec)))),
                    (5, Some(self.ctime.encode())),
                    (6, self.subkey.as_ref().map(EncryptionKey::encode)),
                    (7, self.seq_number.map(|s| der::integer(i64::from(s)))),
                    (8, self.authorization_data.as_deref().map(encode_auth_data)),
                ],
                &self.extra,
            ),
        )
    }

    /// Decodes a decrypted Authenticator.
    pub fn decode(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Self, DecodeError> {
        const AT: &str = "Authenticator";
        let tlv = dec.single(bytes, 0, AT)?;
        let inner = unwrap_app(dec, &tlv, app::AUTHENTICATOR, 0, AT)?;
        let f = dec.fields(&inner, 1, AT, &[0, 1, 2, 3, 4, 5, 6, 7, 8])?;
        Ok(Self {
            vno: dec.integer(&f.req(0)?, AT)?,
            crealm: KString::decode(dec, &f.req(1)?, AT)?,
            cname: PrincipalName::decode(dec, &f.req(2)?, 3)?,
            cksum: f.get(3).map(|t| Checksum::decode(dec, &t, 3)).transpose()?,
            cusec: dec.microseconds(&f.req(4)?, AT)?,
            ctime: KerberosTime::decode(dec, &f.req(5)?, AT)?,
            subkey: f
                .get(6)
                .map(|t| EncryptionKey::decode(dec, &t, 3))
                .transpose()?,
            seq_number: f.get(7).map(|t| dec.uint32(&t, AT)).transpose()?,
            authorization_data: f.get(8).map(|t| decode_auth_data(dec, &t, 3)).transpose()?,
            extra: f.extra,
        })
    }
}

/// AP-REP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ApRep {
    /// pvno.
    pub pvno: i64,
    /// msg-type.
    pub msg_type: i64,
    /// enc-part.
    pub enc_part: EncryptedData,
}

impl ApRep {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            app::AP_REP,
            &der::explicit_sequence(
                &[
                    (0, Some(der::integer(self.pvno))),
                    (1, Some(der::integer(self.msg_type))),
                    (2, Some(self.enc_part.encode())),
                ],
                &[],
            ),
        )
    }

    /// Decodes an AP-REP element.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>) -> Result<Self, DecodeError> {
        const AT: &str = "AP-REP";
        let inner = unwrap_app(dec, tlv, app::AP_REP, 0, AT)?;
        let f = dec.fields(&inner, 1, AT, &[0, 1, 2])?;
        Ok(Self {
            pvno: dec.integer(&f.req(0)?, AT)?,
            msg_type: dec.integer(&f.req(1)?, AT)?,
            enc_part: EncryptedData::decode(dec, &f.req(2)?, 3)?,
        })
    }
}

/// EncAPRepPart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EncApRepPart {
    /// ctime.
    pub ctime: KerberosTime,
    /// cusec.
    pub cusec: u32,
    /// subkey.
    pub subkey: Option<EncryptionKey>,
    /// seq-number.
    pub seq_number: Option<u32>,
}

impl EncApRepPart {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            app::ENC_AP_REP_PART,
            &der::explicit_sequence(
                &[
                    (0, Some(self.ctime.encode())),
                    (1, Some(der::integer(i64::from(self.cusec)))),
                    (2, self.subkey.as_ref().map(EncryptionKey::encode)),
                    (3, self.seq_number.map(|s| der::integer(i64::from(s)))),
                ],
                &[],
            ),
        )
    }
}

/// KRB-PRIV.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KrbPriv {
    /// pvno.
    pub pvno: i64,
    /// msg-type.
    pub msg_type: i64,
    /// enc-part (`[3]`; there is no `[2]`).
    pub enc_part: EncryptedData,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl KrbPriv {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            app::KRB_PRIV,
            &der::explicit_sequence(
                &[
                    (0, Some(der::integer(self.pvno))),
                    (1, Some(der::integer(self.msg_type))),
                    (3, Some(self.enc_part.encode())),
                ],
                &self.extra,
            ),
        )
    }

    /// Decodes a KRB-PRIV from a complete byte string.
    pub fn decode_bytes(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Self, DecodeError> {
        const AT: &str = "KRB-PRIV";
        let tlv = dec.single(bytes, 0, AT)?;
        let inner = unwrap_app(dec, &tlv, app::KRB_PRIV, 0, AT)?;
        let f = dec.fields(&inner, 1, AT, &[0, 1, 3])?;
        let pvno = dec.integer(&f.req(0)?, AT)?;
        let msg_type = dec.integer(&f.req(1)?, AT)?;
        check_header(dec, pvno, msg_type, app::KRB_PRIV, AT)?;
        Ok(Self {
            pvno,
            msg_type,
            enc_part: EncryptedData::decode(dec, &f.req(3)?, 3)?,
            extra: f.extra,
        })
    }
}

/// EncKrbPrivPart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EncKrbPrivPart {
    /// user-data (hex when serialised).
    #[serde(with = "crate::serde_hex")]
    pub user_data: Vec<u8>,
    /// timestamp.
    pub timestamp: Option<KerberosTime>,
    /// usec.
    pub usec: Option<u32>,
    /// seq-number.
    pub seq_number: Option<u32>,
    /// s-address.
    pub s_address: Option<HostAddress>,
    /// r-address.
    pub r_address: Option<HostAddress>,
}

impl EncKrbPrivPart {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            app::ENC_KRB_PRIV_PART,
            &der::explicit_sequence(
                &[
                    (0, Some(der::octet_string(&self.user_data))),
                    (1, self.timestamp.as_ref().map(KerberosTime::encode)),
                    (2, self.usec.map(|u| der::integer(i64::from(u)))),
                    (3, self.seq_number.map(|s| der::integer(i64::from(s)))),
                    (4, self.s_address.as_ref().map(HostAddress::encode)),
                    (5, self.r_address.as_ref().map(HostAddress::encode)),
                ],
                &[],
            ),
        )
    }

    /// Decodes a decrypted EncKrbPrivPart. `s-address` is tolerated as absent.
    pub fn decode(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Self, DecodeError> {
        const AT: &str = "EncKrbPrivPart";
        let tlv = dec.single(bytes, 0, AT)?;
        let inner = unwrap_app(dec, &tlv, app::ENC_KRB_PRIV_PART, 0, AT)?;
        let f = dec.fields(&inner, 1, AT, &[0, 1, 2, 3, 4, 5])?;
        Ok(Self {
            user_data: dec.octets(&f.req(0)?, AT)?,
            timestamp: f
                .get(1)
                .map(|t| KerberosTime::decode(dec, &t, AT))
                .transpose()?,
            usec: f.get(2).map(|t| dec.microseconds(&t, AT)).transpose()?,
            seq_number: f.get(3).map(|t| dec.uint32(&t, AT)).transpose()?,
            s_address: f
                .get(4)
                .map(|t| HostAddress::decode(dec, &t, 3))
                .transpose()?,
            r_address: f
                .get(5)
                .map(|t| HostAddress::decode(dec, &t, 3))
                .transpose()?,
        })
    }
}
