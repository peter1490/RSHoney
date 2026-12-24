//! Pre-authentication data values (RFC 4120 §5.2.7, RFC 6113, MS-KILE, MS-SFU).
//!
//! Type numbers are protocol registry values used to *parse* requests; nothing here decides
//! what the façade sends — that comes from the persona.

use serde::Serialize;

use super::types::*;
use crate::der::{self, DecodeError, Decoder, Deviation, RawField};
use crate::time::KerberosTime;

/// PA-TGS-REQ (AP-REQ).
pub const PA_TGS_REQ: i32 = 1;
/// PA-ENC-TIMESTAMP.
pub const PA_ENC_TIMESTAMP: i32 = 2;
/// PA-PW-SALT.
pub const PA_PW_SALT: i32 = 3;
/// PA-ETYPE-INFO.
pub const PA_ETYPE_INFO: i32 = 11;
/// PA-PK-AS-REQ (old, Windows 2000 PKINIT).
pub const PA_PK_AS_REQ_OLD: i32 = 14;
/// PA-PK-AS-REP (old).
pub const PA_PK_AS_REP_OLD: i32 = 15;
/// PA-PK-AS-REQ.
pub const PA_PK_AS_REQ: i32 = 16;
/// PA-PK-AS-REP.
pub const PA_PK_AS_REP: i32 = 17;
/// PA-ETYPE-INFO2.
pub const PA_ETYPE_INFO2: i32 = 19;
/// PA-SVR-REFERRAL-INFO.
pub const PA_SVR_REFERRAL_INFO: i32 = 20;
/// PA-PAC-REQUEST (MS-KILE).
pub const PA_PAC_REQUEST: i32 = 128;
/// PA-FOR-USER (MS-SFU, S4U2self).
pub const PA_FOR_USER: i32 = 129;
/// PA-FOR-X509-USER (MS-SFU).
pub const PA_FOR_X509_USER: i32 = 130;
/// PA-FX-COOKIE.
pub const PA_FX_COOKIE: i32 = 133;
/// PA-FX-FAST.
pub const PA_FX_FAST: i32 = 136;
/// PA-FX-ERROR.
pub const PA_FX_ERROR: i32 = 137;
/// PA-ENCRYPTED-CHALLENGE.
pub const PA_ENCRYPTED_CHALLENGE: i32 = 138;
/// PA-REQ-ENC-PA-REP (RFC 6806).
pub const PA_REQ_ENC_PA_REP: i32 = 149;
/// PA-AS-FRESHNESS (RFC 8070).
pub const PA_AS_FRESHNESS: i32 = 150;
/// PA-SUPPORTED-ENCTYPES (MS-KILE).
pub const PA_SUPPORTED_ENCTYPES: i32 = 165;
/// PA-PAC-OPTIONS (MS-KILE).
pub const PA_PAC_OPTIONS: i32 = 167;

/// A label for a PA-DATA type, for telemetry.
pub fn pa_name(t: i32) -> &'static str {
    match t {
        PA_TGS_REQ => "pa-tgs-req",
        PA_ENC_TIMESTAMP => "pa-enc-timestamp",
        PA_PW_SALT => "pa-pw-salt",
        PA_ETYPE_INFO => "pa-etype-info",
        PA_PK_AS_REQ_OLD => "pa-pk-as-req-old",
        PA_PK_AS_REP_OLD => "pa-pk-as-rep-old",
        PA_PK_AS_REQ => "pa-pk-as-req",
        PA_PK_AS_REP => "pa-pk-as-rep",
        PA_ETYPE_INFO2 => "pa-etype-info2",
        PA_SVR_REFERRAL_INFO => "pa-svr-referral-info",
        PA_PAC_REQUEST => "pa-pac-request",
        PA_FOR_USER => "pa-for-user",
        PA_FOR_X509_USER => "pa-for-x509-user",
        PA_FX_COOKIE => "pa-fx-cookie",
        PA_FX_FAST => "pa-fx-fast",
        PA_FX_ERROR => "pa-fx-error",
        PA_ENCRYPTED_CHALLENGE => "pa-encrypted-challenge",
        PA_REQ_ENC_PA_REP => "pa-req-enc-pa-rep",
        PA_AS_FRESHNESS => "pa-as-freshness",
        PA_SUPPORTED_ENCTYPES => "pa-supported-enctypes",
        PA_PAC_OPTIONS => "pa-pac-options",
        _ => "unknown",
    }
}

/// PA-ENC-TS-ENC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PaEncTsEnc {
    /// patimestamp.
    pub patimestamp: KerberosTime,
    /// pausec.
    pub pausec: Option<u32>,
}

impl PaEncTsEnc {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(self.patimestamp.encode())),
                (1, self.pausec.map(|u| der::integer(i64::from(u)))),
            ],
            &[],
        )
    }

    /// Decodes a decrypted PA-ENC-TS-ENC.
    pub fn decode(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Self, DecodeError> {
        const AT: &str = "PA-ENC-TS-ENC";
        let tlv = dec.single(bytes, 0, AT)?;
        let f = dec.fields(&tlv, 0, AT, &[0, 1])?;
        Ok(Self {
            patimestamp: KerberosTime::decode(dec, &f.req(0)?, AT)?,
            pausec: f.get(1).map(|t| dec.microseconds(&t, AT)).transpose()?,
        })
    }
}

/// Decodes the EncryptedData inside PA-ENC-TIMESTAMP.
pub fn decode_encrypted(dec: &mut Decoder<'_>, value: &[u8]) -> Result<EncryptedData, DecodeError> {
    let tlv = dec.single(value, 1, "PA-ENC-TIMESTAMP")?;
    EncryptedData::decode(dec, &tlv, 1)
}

/// ETYPE-INFO2-ENTRY.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EtypeInfo2Entry {
    /// etype.
    pub etype: i32,
    /// salt.
    pub salt: Option<KString>,
    /// s2kparams (hex when serialised).
    #[serde(serialize_with = "crate::serde_hex::option")]
    pub s2kparams: Option<Vec<u8>>,
}

/// Encodes ETYPE-INFO2.
pub fn encode_etype_info2(entries: &[EtypeInfo2Entry]) -> Vec<u8> {
    der::sequence_of(entries.iter().map(|e| {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(e.etype)))),
                (1, e.salt.as_ref().map(KString::encode)),
                (2, e.s2kparams.as_deref().map(der::octet_string)),
            ],
            &[],
        )
    }))
}

/// Decodes ETYPE-INFO2.
pub fn decode_etype_info2(
    dec: &mut Decoder<'_>,
    bytes: &[u8],
) -> Result<Vec<EtypeInfo2Entry>, DecodeError> {
    const AT: &str = "ETYPE-INFO2";
    let tlv = dec.single(bytes, 0, AT)?;
    let list = dec.sequence_of(&tlv, 0, AT)?;
    let mut out = Vec::with_capacity(list.len());
    for t in &list {
        let f = dec.fields(t, 1, AT, &[0, 1, 2])?;
        out.push(EtypeInfo2Entry {
            etype: dec.int32(&f.req(0)?, AT)?,
            salt: f.get(1).map(|t| KString::decode(dec, &t, AT)).transpose()?,
            s2kparams: f.get(2).map(|t| dec.octets(&t, AT)).transpose()?,
        });
    }
    Ok(out)
}

/// ETYPE-INFO-ENTRY.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EtypeInfoEntry {
    /// etype.
    pub etype: i32,
    /// salt (hex when serialised).
    #[serde(serialize_with = "crate::serde_hex::option")]
    pub salt: Option<Vec<u8>>,
}

/// Encodes ETYPE-INFO.
pub fn encode_etype_info(entries: &[EtypeInfoEntry]) -> Vec<u8> {
    der::sequence_of(entries.iter().map(|e| {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(e.etype)))),
                (1, e.salt.as_deref().map(der::octet_string)),
            ],
            &[],
        )
    }))
}

/// KERB-PA-PAC-REQUEST.
pub fn decode_pac_request(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<bool, DecodeError> {
    const AT: &str = "KERB-PA-PAC-REQUEST";
    let tlv = dec.single(bytes, 1, AT)?;
    let f = dec.fields(&tlv, 1, AT, &[0])?;
    dec.boolean(&f.req(0)?, AT)
}

/// Encodes KERB-PA-PAC-REQUEST.
pub fn encode_pac_request(include: bool) -> Vec<u8> {
    der::explicit_sequence(&[(0, Some(der::boolean(include)))], &[])
}

/// PA-PAC-OPTIONS flags.
pub fn decode_pac_options(
    dec: &mut Decoder<'_>,
    bytes: &[u8],
) -> Result<KerberosFlags, DecodeError> {
    const AT: &str = "PA-PAC-OPTIONS";
    let tlv = dec.single(bytes, 1, AT)?;
    let f = dec.fields(&tlv, 1, AT, &[0])?;
    KerberosFlags::decode(dec, &f.req(0)?, AT)
}

/// PA-FOR-USER (S4U2self).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PaForUser {
    /// userName.
    pub user_name: PrincipalName,
    /// userRealm.
    pub user_realm: KString,
    /// cksum.
    pub cksum: Checksum,
    /// auth-package.
    pub auth_package: KString,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl PaForUser {
    /// Decodes PA-FOR-USER.
    pub fn decode(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Self, DecodeError> {
        const AT: &str = "PA-FOR-USER";
        let tlv = dec.single(bytes, 1, AT)?;
        let f = dec.fields(&tlv, 1, AT, &[0, 1, 2, 3])?;
        Ok(Self {
            user_name: PrincipalName::decode(dec, &f.req(0)?, 3)?,
            user_realm: KString::decode(dec, &f.req(1)?, AT)?,
            cksum: Checksum::decode(dec, &f.req(2)?, 3)?,
            auth_package: KString::decode(dec, &f.req(3)?, AT)?,
            extra: f.extra,
        })
    }

    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(self.user_name.encode())),
                (1, Some(self.user_realm.encode())),
                (2, Some(self.cksum.encode())),
                (3, Some(self.auth_package.encode())),
            ],
            &self.extra,
        )
    }
}

/// Fails with an empty-sequence deviation helper (shared with callers that decode lists).
pub fn note_empty(dec: &mut Decoder<'_>, len: usize, at: &'static str) -> Result<(), DecodeError> {
    if len == 0 {
        dec.deviation(Deviation::EmptySequence, at)?;
    }
    Ok(())
}

/// Whether `bytes` has the outer shape of PA-S4U-X509-USER (MS-SFU §2.2.2): a SEQUENCE of a
/// user-id SEQUENCE and a checksum SEQUENCE. Their contents are not read.
pub fn decodes_as_s4u_x509_user(dec: &mut Decoder<'_>, bytes: &[u8]) -> bool {
    const AT: &str = "PA-S4U-X509-USER";
    let Ok(tlv) = dec.single(bytes, 1, AT) else {
        return false;
    };
    let Ok(fields) = dec.fields(&tlv, 1, AT, &[0, 1]) else {
        return false;
    };
    [0, 1].into_iter().all(|n| {
        fields
            .req(n)
            .is_ok_and(|v| dec.fields(&v, 2, AT, &[0, 1, 2, 3, 4]).is_ok())
    })
}
