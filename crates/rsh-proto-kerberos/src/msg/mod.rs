//! The Kerberos message set: typed, lossless decoding and byte-exact encoding.
//!
//! Decoders keep every unknown field as a [`crate::der::RawField`] and report every tolerated
//! deviation through the [`crate::der::Decoder`]. Encoders write canonical DER of exactly
//! what the structure holds: every data-driven choice (string tags, time strings, optional
//! fields) is made when the structure is built, from the persona.

pub mod ap;
pub mod error;
pub mod fast;
pub mod kdc;
pub mod kpasswd;
pub mod padata;
pub mod types;

use serde::Serialize;

use crate::der::{self, DecodeError, Decoder, Tag};
pub use ap::{ApRep, ApReq, Authenticator, EncApRepPart, EncKrbPrivPart, KrbPriv};
pub use error::{KrbError, TypedDataEntry};
pub use kdc::{EncKdcRepPart, EncTicketPart, KdcRep, KdcReq, KdcReqBody, Ticket, app};
pub use types::{
    AuthDataEntry, Checksum, EncryptedData, EncryptionKey, HostAddress, KString, KerberosFlags,
    LastReqEntry, PaData, PrincipalName, TransitedEncoding,
};

/// Any top-level Kerberos message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", content = "message", rename_all = "snake_case")]
pub enum Message {
    /// AS-REQ.
    AsReq(KdcReq),
    /// TGS-REQ.
    TgsReq(KdcReq),
    /// AS-REP.
    AsRep(KdcRep),
    /// TGS-REP.
    TgsRep(KdcRep),
    /// AP-REQ.
    ApReq(ApReq),
    /// AP-REP.
    ApRep(ApRep),
    /// KRB-ERROR.
    KrbError(KrbError),
    /// A well-formed element of another type (KRB-SAFE, KRB-CRED, unknown tags…).
    Other {
        /// Its outer tag.
        tag: Tag,
    },
}

/// Decodes one top-level message filling `bytes` (trailing bytes are a deviation).
pub fn decode_message(dec: &mut Decoder<'_>, bytes: &[u8]) -> Result<Message, DecodeError> {
    let tlv = dec.single(bytes, 0, "message")?;
    if tlv.tag.class != der::CLASS_APPLICATION || !tlv.tag.constructed {
        return Ok(Message::Other { tag: tlv.tag });
    }
    Ok(match tlv.tag.number {
        app::AS_REQ => Message::AsReq(KdcReq::decode(dec, &tlv)?),
        app::TGS_REQ => Message::TgsReq(KdcReq::decode(dec, &tlv)?),
        app::AS_REP | app::TGS_REP => {
            let r = KdcRep::decode(dec, &tlv)?;
            if r.app_tag == app::AS_REP {
                Message::AsRep(r)
            } else {
                Message::TgsRep(r)
            }
        }
        app::AP_REQ => Message::ApReq(ApReq::decode(dec, &tlv, 0)?),
        app::AP_REP => Message::ApRep(ApRep::decode(dec, &tlv)?),
        app::KRB_ERROR => Message::KrbError(KrbError::decode(dec, &tlv)?),
        _ => Message::Other { tag: tlv.tag },
    })
}

/// KDC option and ticket flag bit numbers (RFC 4120 §5.4.1, §5.3; MS-SFU, RFC 6806).
pub mod flags {
    /// forwardable.
    pub const FORWARDABLE: u32 = 1;
    /// forwarded.
    pub const FORWARDED: u32 = 2;
    /// proxiable.
    pub const PROXIABLE: u32 = 3;
    /// proxy.
    pub const PROXY: u32 = 4;
    /// allow-postdate / may-postdate.
    pub const ALLOW_POSTDATE: u32 = 5;
    /// postdated.
    pub const POSTDATED: u32 = 6;
    /// invalid (ticket flag).
    pub const INVALID: u32 = 7;
    /// renewable.
    pub const RENEWABLE: u32 = 8;
    /// initial (ticket flag).
    pub const INITIAL: u32 = 9;
    /// pre-authent (ticket flag).
    pub const PRE_AUTHENT: u32 = 10;
    /// opt-hardware-auth / hw-authent.
    pub const HW_AUTHENT: u32 = 11;
    /// transited-policy-checked (ticket flag).
    pub const TRANSITED_POLICY_CHECKED: u32 = 12;
    /// ok-as-delegate (ticket flag).
    pub const OK_AS_DELEGATE: u32 = 13;
    /// cname-in-addl-tkt (MS-SFU, resource-based constrained delegation).
    pub const CNAME_IN_ADDL_TKT: u32 = 14;
    /// canonicalize (RFC 6806) / name-canonicalize ticket flag.
    pub const CANONICALIZE: u32 = 15;
    /// request-anonymous (RFC 8062).
    pub const REQUEST_ANONYMOUS: u32 = 16;
    /// disable-transited-check.
    pub const DISABLE_TRANSITED_CHECK: u32 = 26;
    /// renewable-ok.
    pub const RENEWABLE_OK: u32 = 27;
    /// enc-tkt-in-skey (user-to-user).
    pub const ENC_TKT_IN_SKEY: u32 = 28;
    /// renew.
    pub const RENEW: u32 = 30;
    /// validate.
    pub const VALIDATE: u32 = 31;
    /// enc-pa-rep (ticket flag, RFC 6806; the same bit as the canonicalize option).
    pub const ENC_PA_REP: u32 = 15;

    /// Names of set KDC options, for telemetry.
    pub fn kdc_option_names(v: u32) -> Vec<&'static str> {
        const NAMES: [(u32, &str); 19] = [
            (FORWARDABLE, "forwardable"),
            (FORWARDED, "forwarded"),
            (PROXIABLE, "proxiable"),
            (PROXY, "proxy"),
            (ALLOW_POSTDATE, "allow-postdate"),
            (POSTDATED, "postdated"),
            (RENEWABLE, "renewable"),
            (HW_AUTHENT, "opt-hardware-auth"),
            (CNAME_IN_ADDL_TKT, "cname-in-addl-tkt"),
            (CANONICALIZE, "canonicalize"),
            (DISABLE_TRANSITED_CHECK, "disable-transited-check"),
            (RENEWABLE_OK, "renewable-ok"),
            (ENC_TKT_IN_SKEY, "enc-tkt-in-skey"),
            (RENEW, "renew"),
            (VALIDATE, "validate"),
            (0, "reserved0"),
            (7, "unused7"),
            (9, "unused9"),
            (10, "unused10"),
        ];
        NAMES
            .iter()
            .filter(|(n, _)| v & (0x8000_0000u32 >> n) != 0)
            .map(|(_, s)| *s)
            .collect()
    }
}
