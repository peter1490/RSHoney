//! RDSTLS PDUs ([MS-RDPBCGR] 2.2.17): the server's Capabilities and Authentication Response
//! PDUs and the client's Authentication Request (redirection password credentials or an
//! auto-reconnect cookie). They travel inside TLS without TPKT framing.

use serde::{Deserialize, Serialize};

use super::rdp::AutoReconnectCookie;
use super::reader::{DecodeError, PutExt, Reader, utf16le_lossy};

/// `RDSTLS_TYPE_CAPABILITIES`.
pub const TYPE_CAPABILITIES: u16 = 0x0001;
/// `RDSTLS_TYPE_AUTHREQ`.
pub const TYPE_AUTHREQ: u16 = 0x0002;
/// `RDSTLS_TYPE_AUTHRSP`.
pub const TYPE_AUTHRSP: u16 = 0x0004;
/// `RDSTLS_DATA_CAPABILITIES`.
pub const DATA_CAPABILITIES: u16 = 0x0001;
/// `RDSTLS_DATA_PASSWORD_CREDS` (2.2.17.2).
pub const DATA_PASSWORD_CREDS: u16 = 0x0001;
/// `RDSTLS_DATA_AUTORECONNECT_COOKIE` (2.2.17.3).
pub const DATA_AUTORECONNECT_COOKIE: u16 = 0x0002;
/// `RDSTLS_DATA_RESULT_CODE`.
pub const DATA_RESULT_CODE: u16 = 0x0001;

/// The common header of RDSTLS PDUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdstlsHeader {
    pub version: u16,
    pub pdu_type: u16,
    pub data_type: u16,
}

/// Length of [`RdstlsHeader`].
pub const HEADER_LEN: usize = 6;

/// Decodes the common header.
pub fn parse_header(data: &[u8]) -> Result<RdstlsHeader, DecodeError> {
    let mut r = Reader::new(data);
    Ok(RdstlsHeader {
        version: r.u16_le("rdstls Version")?,
        pdu_type: r.u16_le("rdstls PduType")?,
        data_type: r.u16_le("rdstls DataType")?,
    })
}

/// A client Authentication Request.
#[derive(Clone, PartialEq, Eq)]
pub enum RdstlsAuthRequest {
    /// `RDSTLS_DATA_PASSWORD_CREDS`.
    Password {
        redirection_guid: Vec<u8>,
        user_name: Vec<u8>,
        domain: Vec<u8>,
        /// The password blob the redirecting server issued (usually encrypted), as sent.
        password: Vec<u8>,
    },
    /// `RDSTLS_DATA_AUTORECONNECT_COOKIE`.
    AutoReconnect { session_id: u32, cookie: Vec<u8> },
}

impl std::fmt::Debug for RdstlsAuthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password { user_name, .. } => f
                .debug_struct("Password")
                .field("user_name", &utf16le_lossy(user_name))
                .finish_non_exhaustive(),
            Self::AutoReconnect { session_id, .. } => f
                .debug_struct("AutoReconnect")
                .field("session_id", session_id)
                .finish_non_exhaustive(),
        }
    }
}

/// What the telemetry reports about an Authentication Request (no secret).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdstlsRequestSummary {
    pub header: RdstlsHeader,
    /// `RedirectionGuid`, decoded as UTF-16LE (a base64 GUID in real redirections).
    pub redirection_guid: Option<String>,
    pub user_name: Option<String>,
    pub domain: Option<String>,
    /// Length of the password blob.
    pub password_len: Option<usize>,
    pub session_id: Option<u32>,
    pub auto_reconnect_cookie: Option<AutoReconnectCookie>,
}

impl RdstlsAuthRequest {
    /// The telemetry summary.
    pub fn summary(&self, header: RdstlsHeader) -> RdstlsRequestSummary {
        match self {
            Self::Password {
                redirection_guid,
                user_name,
                domain,
                password,
            } => RdstlsRequestSummary {
                header,
                redirection_guid: Some(utf16le_lossy(redirection_guid)),
                user_name: Some(utf16le_lossy(user_name)),
                domain: Some(utf16le_lossy(domain)),
                password_len: Some(password.len()),
                session_id: None,
                auto_reconnect_cookie: None,
            },
            Self::AutoReconnect { session_id, cookie } => RdstlsRequestSummary {
                header,
                redirection_guid: None,
                user_name: None,
                domain: None,
                password_len: None,
                session_id: Some(*session_id),
                auto_reconnect_cookie: Some(AutoReconnectCookie::parse(cookie)),
            },
        }
    }
}

/// Decodes a complete Authentication Request PDU.
pub fn parse_auth_request(data: &[u8]) -> Result<(RdstlsHeader, RdstlsAuthRequest), DecodeError> {
    let mut r = Reader::new(data);
    let header = RdstlsHeader {
        version: r.u16_le("rdstls Version")?,
        pdu_type: r.u16_le("rdstls PduType")?,
        data_type: r.u16_le("rdstls DataType")?,
    };
    if header.pdu_type != TYPE_AUTHREQ {
        return Err(r.invalid(
            "rdstls PduType",
            format!("0x{:04x} is not an authentication request", header.pdu_type),
        ));
    }
    let mut field = |what: &'static str| -> Result<Vec<u8>, DecodeError> {
        let n = r.u16_le(what)?;
        Ok(r.take(usize::from(n), what)?.to_vec())
    };
    let request = match header.data_type {
        DATA_PASSWORD_CREDS => RdstlsAuthRequest::Password {
            redirection_guid: field("rdstls RedirectionGuid")?,
            user_name: field("rdstls UserName")?,
            domain: field("rdstls Domain")?,
            password: field("rdstls Password")?,
        },
        DATA_AUTORECONNECT_COOKIE => {
            let session_id = r.u32_le("rdstls SessionId")?;
            let n = r.u16_le("rdstls AutoReconnectCookieLength")?;
            let cookie = r
                .take(usize::from(n), "rdstls AutoReconnectCookie")?
                .to_vec();
            RdstlsAuthRequest::AutoReconnect { session_id, cookie }
        }
        other => {
            return Err(r.invalid(
                "rdstls DataType",
                format!("0x{other:04x} in an authentication request"),
            ));
        }
    };
    Ok((header, request))
}

/// Encodes the server's Capabilities PDU.
pub fn encode_capabilities(version: u16, supported_versions: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.put_u16_le(version);
    out.put_u16_le(TYPE_CAPABILITIES);
    out.put_u16_le(DATA_CAPABILITIES);
    out.put_u16_le(supported_versions);
    out
}

/// Encodes the server's Authentication Response PDU.
pub fn encode_auth_response(version: u16, result_code: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.put_u16_le(version);
    out.put_u16_le(TYPE_AUTHRSP);
    out.put_u16_le(DATA_RESULT_CODE);
    out.put_u32_le(result_code);
    out
}
