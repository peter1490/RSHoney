//! Credentials carried by `Authorization` and `Proxy-Authorization` fields.
//!
//! The engine captures `Basic` credentials as [`CapturedCredential`] events. Other schemes
//! (`NTLM`, `Negotiate`, `Bearer`, `Digest`) are exposed as raw tokens through
//! [`authorizations`]: their exchanges are multi-leg and response-dependent, so the handler
//! drives them (for NTLM and SPNEGO through `rsh_base::TokenExchangeFactory`).

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use rsh_base::{CapturedCredential, CapturedSecret};
use serde::{Deserialize, Serialize};

use crate::head::{RequestHead, is_ws};
use crate::raw::RawBytes;

/// One authorization field, split into scheme and credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    /// Index into [`RequestHead::headers`].
    pub header: usize,
    /// Whether the field is `Proxy-Authorization`.
    pub proxy: bool,
    /// Scheme token with original casing (`Basic`, `NTLM`, `Negotiate`...).
    pub scheme: RawBytes,
    /// Everything after the scheme and its whitespace (a base64 token for most schemes).
    pub credentials: RawBytes,
}

impl Authorization {
    /// The credentials decoded as base64 (padded or not), when they are.
    pub fn decoded_token(&self) -> Option<Vec<u8>> {
        let t = self.credentials.as_slice();
        STANDARD
            .decode(t)
            .or_else(|_| STANDARD_NO_PAD.decode(t))
            .ok()
    }

    /// Case-insensitive scheme comparison.
    pub fn is_scheme(&self, scheme: &str) -> bool {
        self.scheme.eq_ignore_ascii_case(scheme.as_bytes())
    }
}

/// Every `Authorization` and `Proxy-Authorization` field of `head`, in order.
pub fn authorizations(head: &RequestHead) -> Vec<Authorization> {
    let mut out = Vec::new();
    for (i, h) in head.headers.iter().enumerate() {
        let proxy = h.is("proxy-authorization");
        if !proxy && !h.is("authorization") {
            continue;
        }
        let v = h.value.as_slice();
        let scheme_len = v.iter().position(|&b| is_ws(b)).unwrap_or(v.len());
        let rest = v.get(scheme_len..).unwrap_or_default();
        let skip = rest.iter().take_while(|&&b| is_ws(b)).count();
        let start = scheme_len.saturating_add(skip).min(v.len());
        out.push(Authorization {
            header: i,
            proxy,
            scheme: RawBytes(h.value.bytes().slice(..scheme_len.min(v.len()))),
            credentials: RawBytes(h.value.bytes().slice(start..)),
        });
    }
    out
}

/// The credential of a `Basic` authorization, if it is one and decodes.
///
/// `DOMAIN\user` user names are split into domain and user name.
pub fn basic_credential(auth: &Authorization) -> Option<CapturedCredential> {
    if !auth.is_scheme("basic") {
        return None;
    }
    let decoded = auth.decoded_token()?;
    let (user, secret) = match decoded.iter().position(|&b| b == b':') {
        Some(c) => {
            let user = decoded.get(..c).unwrap_or_default();
            let pass = decoded.get(c.saturating_add(1)..).unwrap_or_default();
            let secret = match std::str::from_utf8(pass) {
                Ok(p) => CapturedSecret::Plaintext {
                    password: p.to_owned(),
                },
                Err(_) => CapturedSecret::PlaintextBytes {
                    password: pass.to_vec(),
                },
            };
            (user, secret)
        }
        None => (decoded.as_slice(), CapturedSecret::None),
    };
    let user = String::from_utf8_lossy(user).into_owned();
    let (domain, username) = match user.split_once('\\') {
        Some((d, u)) => (Some(d.to_owned()), u.to_owned()),
        None => (None, user),
    };
    Some(CapturedCredential {
        mechanism: "basic".to_owned(),
        username: Some(username),
        domain,
        workstation: None,
        secret,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::AnomalySink;
    use crate::head::parse_head;
    use bytes::Bytes;

    fn head(raw: &'static [u8]) -> RequestHead {
        parse_head(Bytes::from_static(raw), false, &mut AnomalySink::new(8))
    }

    #[test]
    fn basic_is_captured() {
        // "CORP\alice:s3cr:et"
        let h = head(
            b"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: basic Q09SUFxhbGljZTpzM2NyOmV0\r\n\r\n",
        );
        let a = authorizations(&h);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].scheme, "basic");
        let c = basic_credential(&a[0]).unwrap();
        assert_eq!(c.username.as_deref(), Some("alice"));
        assert_eq!(c.domain.as_deref(), Some("CORP"));
        assert_eq!(
            c.secret,
            CapturedSecret::Plaintext {
                password: "s3cr:et".into()
            }
        );
    }

    #[test]
    fn other_schemes_and_garbage() {
        let h = head(
            b"GET / HTTP/1.1\r\nProxy-Authorization: NTLM TlRMTVNTUAABAAAA\r\nAuthorization: Basic !!!\r\nAuthorization: Basic\r\n\r\n",
        );
        let a = authorizations(&h);
        assert_eq!(a.len(), 3);
        assert!(a[0].proxy && a[0].is_scheme("ntlm"));
        assert_eq!(&a[0].decoded_token().unwrap()[..7], b"NTLMSSP");
        assert!(basic_credential(&a[0]).is_none());
        assert!(basic_credential(&a[1]).is_none());
        assert_eq!(a[2].credentials, "");
        let c = basic_credential(&a[2]).unwrap();
        assert_eq!(c.username.as_deref(), Some(""));
        assert_eq!(c.secret, CapturedSecret::None);
    }

    #[test]
    fn non_utf8_password_kept_as_bytes() {
        // "u:\xff\xfe"
        let h = head(b"GET / HTTP/1.1\r\nAuthorization: Basic dTr//g==\r\n\r\n");
        let c = basic_credential(&authorizations(&h)[0]).unwrap();
        assert_eq!(
            c.secret,
            CapturedSecret::PlaintextBytes {
                password: vec![0xff, 0xfe]
            }
        );
    }
}
