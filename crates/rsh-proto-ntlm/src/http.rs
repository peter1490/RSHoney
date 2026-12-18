//! HTTP helpers: `Authorization: NTLM|Negotiate <base64>` and the `WWW-Authenticate`
//! continuation value.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_PAD_INDIFFERENT};
use rsh_base::Mechanism;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// HTTP authentication schemes carried by this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpAuthScheme {
    /// `NTLM`: raw NTLMSSP tokens.
    Ntlm,
    /// `Negotiate`: SPNEGO tokens (or raw NTLMSSP from some clients).
    Negotiate,
}

impl HttpAuthScheme {
    /// The token-exchange mechanism for this scheme.
    pub fn mechanism(self) -> Mechanism {
        match self {
            Self::Ntlm => Mechanism::Ntlm,
            Self::Negotiate => Mechanism::Spnego,
        }
    }
}

/// A decoded `Authorization` header value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpAuthorization {
    pub scheme: HttpAuthScheme,
    /// The scheme exactly as the client spelled it (fingerprint material).
    pub scheme_text: String,
    /// The decoded token.
    pub token: Vec<u8>,
}

/// Why an `NTLM` / `Negotiate` header value could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum HttpAuthError {
    #[error("scheme without a token")]
    MissingToken,
    #[error("token longer than the limit")]
    TooLong,
    #[error("token is not base64: {0}")]
    Base64(String),
}

fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// Decodes an `Authorization` (or `Proxy-Authorization`) header value.
///
/// Returns `Ok(None)` for other schemes (`Basic`, `Bearer`...). The scheme is matched
/// case-insensitively; the token may omit its `=` padding. `max_token_len` bounds the decoded
/// size (use the persona's `limits.max_token_len`).
pub fn parse_authorization(
    value: &[u8],
    max_token_len: usize,
) -> Result<Option<HttpAuthorization>, HttpAuthError> {
    let start = value
        .iter()
        .position(|b| !is_ows(*b))
        .unwrap_or(value.len());
    let value = value.get(start..).unwrap_or_default();
    let split = value.iter().position(|b| is_ows(*b)).unwrap_or(value.len());
    let (scheme_bytes, rest) = value.split_at(split);
    let scheme = if scheme_bytes.eq_ignore_ascii_case(b"NTLM") {
        HttpAuthScheme::Ntlm
    } else if scheme_bytes.eq_ignore_ascii_case(b"Negotiate") {
        HttpAuthScheme::Negotiate
    } else {
        return Ok(None);
    };
    let token_start = rest.iter().position(|b| !is_ows(*b)).unwrap_or(rest.len());
    let token_end = rest
        .iter()
        .rposition(|b| !is_ows(*b))
        .map_or(token_start, |p| p.saturating_add(1));
    let b64 = rest.get(token_start..token_end).unwrap_or_default();
    if b64.is_empty() {
        return Err(HttpAuthError::MissingToken);
    }
    let max_b64 = max_token_len
        .saturating_add(2)
        .saturating_div(3)
        .saturating_mul(4);
    if b64.len() > max_b64 {
        return Err(HttpAuthError::TooLong);
    }
    let token = STANDARD_PAD_INDIFFERENT
        .decode(b64)
        .map_err(|e| HttpAuthError::Base64(e.to_string()))?;
    if token.len() > max_token_len {
        return Err(HttpAuthError::TooLong);
    }
    Ok(Some(HttpAuthorization {
        scheme,
        scheme_text: String::from_utf8_lossy(scheme_bytes).into_owned(),
        token,
    }))
}

/// The `WWW-Authenticate` value carrying `token`: `"<scheme_label> <base64>"`.
///
/// `scheme_label` is the spelling the product uses (`NTLM`, `Negotiate`), taken from the
/// engine's persona.
pub fn www_authenticate(scheme_label: &str, token: &[u8]) -> String {
    let cap = token
        .len()
        .div_ceil(3)
        .saturating_mul(4)
        .saturating_add(scheme_label.len())
        .saturating_add(1);
    let mut s = String::with_capacity(cap);
    s.push_str(scheme_label);
    s.push(' ');
    STANDARD.encode_string(token, &mut s);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_variants() {
        let v = parse_authorization(b"NTLM TlRMTVNTUAABAAAAB4IIog==", 1024)
            .unwrap()
            .unwrap();
        assert_eq!(v.scheme, HttpAuthScheme::Ntlm);
        assert_eq!(&v.token[..8], b"NTLMSSP\0");
        let v = parse_authorization(b"  negotiate\tTlRMTVNTUAABAAAAB4IIog  ", 1024)
            .unwrap()
            .unwrap();
        assert_eq!(v.scheme, HttpAuthScheme::Negotiate);
        assert_eq!(v.scheme_text, "negotiate");
        assert_eq!(v.scheme.mechanism(), Mechanism::Spnego);
        assert_eq!(parse_authorization(b"Basic YTpi", 1024), Ok(None));
        assert_eq!(parse_authorization(b"", 1024), Ok(None));
        assert_eq!(
            parse_authorization(b"NTLM ", 1024),
            Err(HttpAuthError::MissingToken)
        );
        assert!(matches!(
            parse_authorization(b"NTLM ***", 1024),
            Err(HttpAuthError::Base64(_))
        ));
        assert_eq!(
            parse_authorization(b"NTLM TlRMTVNTUAABAAAAB4IIog==", 4),
            Err(HttpAuthError::TooLong)
        );
    }

    #[test]
    fn format() {
        assert_eq!(www_authenticate("NTLM", b"NTLMSSP\0"), "NTLM TlRMTVNTUAA=");
    }
}
