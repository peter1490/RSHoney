//! KRB-ERROR and TYPED-DATA (RFC 4120 §5.9).

use serde::Serialize;

use super::kdc::{app, check_header, unwrap_app};
use super::types::*;
use crate::der::{self, DecodeError, Decoder, RawField, Tlv};
use crate::time::KerberosTime;

/// KRB-ERROR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KrbError {
    /// pvno.
    pub pvno: i64,
    /// msg-type.
    pub msg_type: i64,
    /// ctime.
    pub ctime: Option<KerberosTime>,
    /// cusec.
    pub cusec: Option<u32>,
    /// stime.
    pub stime: KerberosTime,
    /// susec.
    pub susec: u32,
    /// error-code.
    pub error_code: i32,
    /// crealm.
    pub crealm: Option<KString>,
    /// cname.
    pub cname: Option<PrincipalName>,
    /// realm (service realm).
    pub realm: KString,
    /// sname (service name).
    pub sname: PrincipalName,
    /// e-text.
    pub e_text: Option<KString>,
    /// e-data (hex when serialised).
    #[serde(serialize_with = "crate::serde_hex::option")]
    pub e_data: Option<Vec<u8>>,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl KrbError {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::application(
            app::KRB_ERROR,
            &der::explicit_sequence(
                &[
                    (0, Some(der::integer(self.pvno))),
                    (1, Some(der::integer(self.msg_type))),
                    (2, self.ctime.as_ref().map(KerberosTime::encode)),
                    (3, self.cusec.map(|u| der::integer(i64::from(u)))),
                    (4, Some(self.stime.encode())),
                    (5, Some(der::integer(i64::from(self.susec)))),
                    (6, Some(der::integer(i64::from(self.error_code)))),
                    (7, self.crealm.as_ref().map(KString::encode)),
                    (8, self.cname.as_ref().map(PrincipalName::encode)),
                    (9, Some(self.realm.encode())),
                    (10, Some(self.sname.encode())),
                    (11, self.e_text.as_ref().map(KString::encode)),
                    (12, self.e_data.as_deref().map(der::octet_string)),
                ],
                &self.extra,
            ),
        )
    }

    /// Decodes a KRB-ERROR element.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>) -> Result<Self, DecodeError> {
        const AT: &str = "KRB-ERROR";
        let inner = unwrap_app(dec, tlv, app::KRB_ERROR, 0, AT)?;
        let f = dec.fields(&inner, 1, AT, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])?;
        let pvno = dec.integer(&f.req(0)?, AT)?;
        let msg_type = dec.integer(&f.req(1)?, AT)?;
        check_header(dec, pvno, msg_type, app::KRB_ERROR, AT)?;
        Ok(Self {
            pvno,
            msg_type,
            ctime: f
                .get(2)
                .map(|t| KerberosTime::decode(dec, &t, AT))
                .transpose()?,
            cusec: f.get(3).map(|t| dec.microseconds(&t, AT)).transpose()?,
            stime: KerberosTime::decode(dec, &f.req(4)?, AT)?,
            susec: dec.microseconds(&f.req(5)?, AT)?,
            error_code: dec.int32(&f.req(6)?, AT)?,
            crealm: f.get(7).map(|t| KString::decode(dec, &t, AT)).transpose()?,
            cname: f
                .get(8)
                .map(|t| PrincipalName::decode(dec, &t, 3))
                .transpose()?,
            realm: KString::decode(dec, &f.req(9)?, AT)?,
            sname: PrincipalName::decode(dec, &f.req(10)?, 3)?,
            e_text: f
                .get(11)
                .map(|t| KString::decode(dec, &t, AT))
                .transpose()?,
            e_data: f.get(12).map(|t| dec.octets(&t, AT)).transpose()?,
            extra: f.extra,
        })
    }
}

/// One TYPED-DATA element.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TypedDataEntry {
    /// data-type.
    pub data_type: i32,
    /// data-value (hex when serialised).
    #[serde(serialize_with = "crate::serde_hex::option")]
    pub data_value: Option<Vec<u8>>,
}

/// Encodes TYPED-DATA.
pub fn encode_typed_data(entries: &[TypedDataEntry]) -> Vec<u8> {
    der::sequence_of(entries.iter().map(|e| {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(e.data_type)))),
                (1, e.data_value.as_deref().map(der::octet_string)),
            ],
            &[],
        )
    }))
}

/// Decodes TYPED-DATA.
pub fn decode_typed_data(
    dec: &mut Decoder<'_>,
    bytes: &[u8],
) -> Result<Vec<TypedDataEntry>, DecodeError> {
    const AT: &str = "TYPED-DATA";
    let tlv = dec.single(bytes, 0, AT)?;
    let list = dec.sequence_of(&tlv, 0, AT)?;
    let mut out = Vec::with_capacity(list.len());
    for t in &list {
        let f = dec.fields(t, 1, AT, &[0, 1])?;
        out.push(TypedDataEntry {
            data_type: dec.int32(&f.req(0)?, AT)?,
            data_value: f.get(1).map(|t| dec.octets(&t, AT)).transpose()?,
        });
    }
    Ok(out)
}

/// Decodes METHOD-DATA (a SEQUENCE OF PA-DATA in an e-data).
pub fn decode_method_data(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Vec<PaData>, DecodeError> {
    let tlv = dec.single(bytes, 0, "METHOD-DATA")?;
    decode_padata(dec, &tlv, 0, "METHOD-DATA")
}
