//! CredSSP structures ([MS-CSSP] 2.2.1): `TSRequest`, `TSCredentials` and the credential
//! payloads, in DER.

use serde::{Deserialize, Serialize};

use super::ber::{self, LengthForm, TAG_INTEGER, TAG_OCTET_STRING, TAG_SEQUENCE};
use super::reader::{DecodeError, EncodeError, Reader};

/// Most negotiation tokens accepted in one `TSRequest`.
const MAX_NEGO_TOKENS: usize = 8;

/// How an `errorCode` INTEGER is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCodeEncoding {
    /// The 32-bit NTSTATUS read as a signed value (`c0 00 00 6d`).
    Signed,
    /// As a non-negative value (`00 c0 00 00 6d`).
    Unsigned,
}

/// Encoding choices for server `TSRequest` messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TsRequestEncoding {
    /// Length form of the outer SEQUENCE and of the context-tagged fields.
    pub length_form: LengthForm,
    /// Encoding of `errorCode`.
    pub error_code: ErrorCodeEncoding,
}

/// A `TSRequest`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TsRequest {
    pub version: u32,
    pub nego_tokens: Vec<Vec<u8>>,
    pub auth_info: Option<Vec<u8>>,
    pub pub_key_auth: Option<Vec<u8>>,
    pub error_code: Option<u32>,
    pub client_nonce: Option<Vec<u8>>,
    /// Context tags this parser does not know (fingerprint material).
    pub unknown_fields: Vec<u8>,
}

fn context_content<'a>(r: &mut Reader<'a>, expected: u8) -> Result<&'a [u8], DecodeError> {
    let (tag, content) = ber::read_tlv(r)?;
    if tag != expected {
        return Err(r.invalid("der", format!("tag 0x{tag:02x}, expected 0x{expected:02x}")));
    }
    Ok(content)
}

fn inner_integer(content: &[u8]) -> Result<u32, DecodeError> {
    let mut r = Reader::new(content);
    let int = context_content(&mut r, TAG_INTEGER)?;
    ber::integer_content_u32(int, &r)
}

fn inner_signed_integer(content: &[u8]) -> Result<u32, DecodeError> {
    let mut r = Reader::new(content);
    let int = context_content(&mut r, TAG_INTEGER)?;
    ber::integer_content_i32_pattern(int, &r)
}

fn inner_octets(content: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut r = Reader::new(content);
    Ok(context_content(&mut r, TAG_OCTET_STRING)?.to_vec())
}

/// Decodes a `TSRequest` (the whole DER message).
pub fn decode_ts_request(data: &[u8]) -> Result<TsRequest, DecodeError> {
    let mut outer = Reader::new(data);
    let body = context_content(&mut outer, TAG_SEQUENCE)?;
    let mut r = Reader::new(body);
    let mut req = TsRequest::default();
    let mut seen_version = false;
    let mut seen = 0u8;
    while !r.is_empty() {
        let (tag, content) = ber::read_tlv(&mut r)?;
        let bit = match tag {
            0xA0..=0xA5 => 1u8 << (tag - 0xA0),
            _ => 0,
        };
        if bit != 0 {
            if seen & bit != 0 {
                return Err(r.invalid("tsrequest", format!("duplicate field 0x{tag:02x}")));
            }
            seen |= bit;
        }
        match tag {
            0xA0 => {
                req.version = inner_integer(content)?;
                seen_version = true;
            }
            0xA1 => req.nego_tokens = decode_nego_data(content)?,
            0xA2 => req.auth_info = Some(inner_octets(content)?),
            0xA3 => req.pub_key_auth = Some(inner_octets(content)?),
            0xA4 => req.error_code = Some(inner_signed_integer(content)?),
            0xA5 => req.client_nonce = Some(inner_octets(content)?),
            other => {
                if req.unknown_fields.len() < 16 {
                    req.unknown_fields.push(other);
                }
            }
        }
    }
    if !seen_version {
        return Err(r.invalid("tsrequest", "missing version"));
    }
    Ok(req)
}

fn decode_nego_data(content: &[u8]) -> Result<Vec<Vec<u8>>, DecodeError> {
    let mut r = Reader::new(content);
    let seq = context_content(&mut r, TAG_SEQUENCE)?;
    let mut items = Reader::new(seq);
    let mut out = Vec::new();
    while !items.is_empty() {
        if out.len() >= MAX_NEGO_TOKENS {
            return Err(items.invalid("negodata", "too many tokens"));
        }
        let item = context_content(&mut items, TAG_SEQUENCE)?;
        let mut ir = Reader::new(item);
        let token = context_content(&mut ir, 0xA0)?;
        out.push(inner_octets(token)?);
    }
    Ok(out)
}

fn tlv(tag: u8, content: &[u8], form: LengthForm) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::with_capacity(content.len().saturating_add(4));
    ber::write_tlv(&mut out, tag, content, form)?;
    Ok(out)
}

/// Encodes a `TSRequest`.
pub fn encode_ts_request(req: &TsRequest, enc: &TsRequestEncoding) -> Result<Vec<u8>, EncodeError> {
    let form = enc.length_form;
    let mut body = Vec::new();
    let version = tlv(
        TAG_INTEGER,
        &ber::integer_bytes_signed_minimal(req.version),
        LengthForm::Minimal,
    )?;
    body.extend(tlv(0xA0, &version, form)?);
    if !req.nego_tokens.is_empty() {
        let mut items = Vec::new();
        for t in &req.nego_tokens {
            let octets = tlv(TAG_OCTET_STRING, t, form)?;
            let tagged = tlv(0xA0, &octets, form)?;
            items.extend(tlv(TAG_SEQUENCE, &tagged, form)?);
        }
        let seq = tlv(TAG_SEQUENCE, &items, form)?;
        body.extend(tlv(0xA1, &seq, form)?);
    }
    if let Some(a) = &req.auth_info {
        body.extend(tlv(0xA2, &tlv(TAG_OCTET_STRING, a, form)?, form)?);
    }
    if let Some(p) = &req.pub_key_auth {
        body.extend(tlv(0xA3, &tlv(TAG_OCTET_STRING, p, form)?, form)?);
    }
    if let Some(code) = req.error_code {
        let content = match enc.error_code {
            ErrorCodeEncoding::Signed => ber::integer_bytes_as_i32(code),
            ErrorCodeEncoding::Unsigned => ber::integer_bytes_signed_minimal(code),
        };
        body.extend(tlv(
            0xA4,
            &tlv(TAG_INTEGER, &content, LengthForm::Minimal)?,
            form,
        )?);
    }
    if let Some(n) = &req.client_nonce {
        body.extend(tlv(0xA5, &tlv(TAG_OCTET_STRING, n, form)?, form)?);
    }
    tlv(TAG_SEQUENCE, &body, form)
}

/// `TSCredentials.credType` for a password.
pub const CRED_TYPE_PASSWORD: u32 = 1;
/// `TSCredentials.credType` for a smart card.
pub const CRED_TYPE_SMARTCARD: u32 = 2;
/// `TSCredentials.credType` for Remote Credential Guard.
pub const CRED_TYPE_REMOTE_GUARD: u32 = 6;

/// `TSCredentials`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsCredentials {
    pub cred_type: u32,
    pub credentials: Vec<u8>,
}

/// Decodes `TSCredentials`.
pub fn decode_ts_credentials(data: &[u8]) -> Result<TsCredentials, DecodeError> {
    let mut outer = Reader::new(data);
    let body = context_content(&mut outer, TAG_SEQUENCE)?;
    let mut r = Reader::new(body);
    let cred_type = inner_integer(context_content(&mut r, 0xA0)?)?;
    let credentials = inner_octets(context_content(&mut r, 0xA1)?)?;
    Ok(TsCredentials {
        cred_type,
        credentials,
    })
}

/// Encodes `TSCredentials` (used by tests and client doubles).
pub fn encode_ts_credentials(c: &TsCredentials) -> Result<Vec<u8>, EncodeError> {
    let form = LengthForm::Minimal;
    let mut body = Vec::new();
    let int = tlv(
        TAG_INTEGER,
        &ber::integer_bytes_signed_minimal(c.cred_type),
        form,
    )?;
    body.extend(tlv(0xA0, &int, form)?);
    body.extend(tlv(
        0xA1,
        &tlv(TAG_OCTET_STRING, &c.credentials, form)?,
        form,
    )?);
    tlv(TAG_SEQUENCE, &body, form)
}

/// `TSPasswordCreds`, with the raw UTF-16LE field bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsPasswordCreds {
    pub domain_name: Vec<u8>,
    pub user_name: Vec<u8>,
    pub password: Vec<u8>,
}

/// Decodes `TSPasswordCreds`.
pub fn decode_password_creds(data: &[u8]) -> Result<TsPasswordCreds, DecodeError> {
    let mut outer = Reader::new(data);
    let body = context_content(&mut outer, TAG_SEQUENCE)?;
    let mut r = Reader::new(body);
    Ok(TsPasswordCreds {
        domain_name: inner_octets(context_content(&mut r, 0xA0)?)?,
        user_name: inner_octets(context_content(&mut r, 0xA1)?)?,
        password: inner_octets(context_content(&mut r, 0xA2)?)?,
    })
}

/// Encodes `TSPasswordCreds` (used by tests and client doubles).
pub fn encode_password_creds(c: &TsPasswordCreds) -> Result<Vec<u8>, EncodeError> {
    let form = LengthForm::Minimal;
    let mut body = Vec::new();
    for (tag, v) in [
        (0xA0, &c.domain_name),
        (0xA1, &c.user_name),
        (0xA2, &c.password),
    ] {
        body.extend(tlv(tag, &tlv(TAG_OCTET_STRING, v, form)?, form)?);
    }
    tlv(TAG_SEQUENCE, &body, form)
}

/// The parts of `TSSmartCardCreds` worth capturing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsSmartCardCreds {
    pub pin: Vec<u8>,
    pub user_hint: Option<Vec<u8>>,
    pub domain_hint: Option<Vec<u8>>,
}

/// Decodes `TSSmartCardCreds` (the CSP data is skipped).
pub fn decode_smartcard_creds(data: &[u8]) -> Result<TsSmartCardCreds, DecodeError> {
    let mut outer = Reader::new(data);
    let body = context_content(&mut outer, TAG_SEQUENCE)?;
    let mut r = Reader::new(body);
    let pin = inner_octets(context_content(&mut r, 0xA0)?)?;
    let _csp = context_content(&mut r, 0xA1)?;
    let mut user_hint = None;
    let mut domain_hint = None;
    while !r.is_empty() {
        let (tag, content) = ber::read_tlv(&mut r)?;
        match tag {
            0xA2 => user_hint = Some(inner_octets(content)?),
            0xA3 => domain_hint = Some(inner_octets(content)?),
            _ => {}
        }
    }
    Ok(TsSmartCardCreds {
        pin,
        user_hint,
        domain_hint,
    })
}

/// The logon credential of `TSRemoteGuardCreds`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsRemoteGuardCreds {
    pub package_name: Vec<u8>,
    pub cred_buffer: Vec<u8>,
}

/// Decodes the `logonCred` of `TSRemoteGuardCreds`.
pub fn decode_remote_guard_creds(data: &[u8]) -> Result<TsRemoteGuardCreds, DecodeError> {
    let mut outer = Reader::new(data);
    let body = context_content(&mut outer, TAG_SEQUENCE)?;
    let mut r = Reader::new(body);
    let logon = context_content(&mut r, 0xA0)?;
    let mut lr = Reader::new(logon);
    let pkg = context_content(&mut lr, TAG_SEQUENCE)?;
    let mut pr = Reader::new(pkg);
    Ok(TsRemoteGuardCreds {
        package_name: inner_octets(context_content(&mut pr, 0xA0)?)?,
        cred_buffer: inner_octets(context_content(&mut pr, 0xA1)?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: TsRequestEncoding = TsRequestEncoding {
        length_form: LengthForm::Minimal,
        error_code: ErrorCodeEncoding::Signed,
    };

    #[test]
    fn ts_request_round_trip() {
        let req = TsRequest {
            version: 6,
            nego_tokens: vec![b"NTLMSSP\0\x01\0\0\0".to_vec()],
            pub_key_auth: Some(vec![1, 2, 3]),
            client_nonce: Some(vec![9; 32]),
            ..TsRequest::default()
        };
        let der = encode_ts_request(&req, &MINIMAL).unwrap();
        assert_eq!(
            der.get(..7).unwrap(),
            [0x30, der[1], 0xa0, 0x03, 0x02, 0x01, 0x06]
        );
        assert_eq!(decode_ts_request(&der).unwrap(), req);
    }

    #[test]
    fn error_code_encodings() {
        let req = TsRequest {
            version: 6,
            error_code: Some(0xC000_006D),
            ..TsRequest::default()
        };
        let signed = encode_ts_request(&req, &MINIMAL).unwrap();
        assert_eq!(
            signed,
            [
                0x30, 0x0d, 0xa0, 0x03, 0x02, 0x01, 0x06, 0xa4, 0x06, 0x02, 0x04, 0xc0, 0x00, 0x00,
                0x6d
            ]
        );
        assert_eq!(
            decode_ts_request(&signed).unwrap().error_code,
            Some(0xC000_006D)
        );
        let unsigned = encode_ts_request(
            &req,
            &TsRequestEncoding {
                length_form: LengthForm::Long2,
                error_code: ErrorCodeEncoding::Unsigned,
            },
        )
        .unwrap();
        assert_eq!(unsigned.get(..4).unwrap(), [0x30, 0x82, 0x00, 0x12]);
        assert_eq!(decode_ts_request(&unsigned).unwrap(), req);
    }

    /// The shape impacket's `rdp_check` sends: version 2, one raw NTLM token.
    #[test]
    fn decodes_minimal_client_request() {
        let token = b"NTLMSSP\0\x01\0\0\0\x07\x82\x08\xa2";
        let l = token.len() as u8;
        let mut der = vec![
            0x30,
            l + 15,
            0xa0,
            3,
            2,
            1,
            2,
            0xa1,
            l + 8,
            0x30,
            l + 6,
            0x30,
        ];
        der.extend_from_slice(&[l + 4, 0xa0, l + 2, 0x04, l]);
        der.extend_from_slice(token);
        let req = decode_ts_request(&der).unwrap();
        assert_eq!(req.version, 2);
        assert_eq!(req.nego_tokens, vec![token.to_vec()]);
    }

    #[test]
    fn rejects_malformed() {
        assert!(decode_ts_request(&[0x30, 0x00]).is_err()); // no version
        assert!(decode_ts_request(&[0x31, 0x00]).is_err());
        assert!(decode_ts_request(&[0x30, 0x05, 0xa0, 0x03, 0x02, 0x01]).is_err());
        let dup = [
            0x30, 0x0a, 0xa0, 0x03, 0x02, 0x01, 0x02, 0xa0, 0x03, 0x02, 0x01, 0x03,
        ];
        assert!(decode_ts_request(&dup).is_err());
    }

    #[test]
    fn credentials_round_trip() {
        let pw = TsPasswordCreds {
            domain_name: vec![b'D', 0],
            user_name: vec![b'u', 0],
            password: vec![b'p', 0, b'w', 0],
        };
        let creds = TsCredentials {
            cred_type: CRED_TYPE_PASSWORD,
            credentials: encode_password_creds(&pw).unwrap(),
        };
        let der = encode_ts_credentials(&creds).unwrap();
        let back = decode_ts_credentials(&der).unwrap();
        assert_eq!(back, creds);
        assert_eq!(decode_password_creds(&back.credentials).unwrap(), pw);
    }
}
