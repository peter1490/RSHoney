//! Credentials carried by `Authorization` and `Proxy-Authorization` fields.
//!
//! The engine captures `Basic` and `Digest` credentials as [`CapturedCredential`] events.
//! `Digest` parameters are parsed ([`DigestAuthorization`]) losslessly, in order. Other
//! schemes (`NTLM`, `Negotiate`, `Bearer`) are exposed as raw tokens through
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

/// Most parameters read from one `Digest` authorization.
const MAX_DIGEST_PARAMS: usize = 64;

/// One `name=value` parameter of a `Digest` authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestParam {
    /// Parameter name with original casing.
    pub name: RawBytes,
    /// The value with quotes removed and quoted-pair escapes resolved.
    pub value: RawBytes,
    /// Exact bytes of the value (quotes included when it was quoted).
    pub raw: RawBytes,
    /// Whether the value was a quoted string.
    pub quoted: bool,
}

/// A `Digest` authorization (RFC 7616), parameters in received order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestAuthorization {
    /// Every parameter, in order (duplicates kept).
    pub params: Vec<DigestParam>,
    /// The parameter list did not parse to its end (the rest is in `rest`).
    pub malformed: bool,
    /// Bytes after the last parameter that parsed.
    pub rest: RawBytes,
    /// More than [`MAX_DIGEST_PARAMS`] parameters: the others are in `rest`.
    pub truncated: bool,
}

impl DigestAuthorization {
    /// The value of the first parameter named `name` (ASCII case-insensitive).
    pub fn get(&self, name: &str) -> Option<&RawBytes> {
        self.params
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name.as_bytes()))
            .map(|p| &p.value)
    }

    pub fn username(&self) -> Option<&RawBytes> {
        self.get("username")
    }
    pub fn realm(&self) -> Option<&RawBytes> {
        self.get("realm")
    }
    pub fn nonce(&self) -> Option<&RawBytes> {
        self.get("nonce")
    }
    pub fn uri(&self) -> Option<&RawBytes> {
        self.get("uri")
    }
    pub fn response(&self) -> Option<&RawBytes> {
        self.get("response")
    }
    pub fn algorithm(&self) -> Option<&RawBytes> {
        self.get("algorithm")
    }
    pub fn qop(&self) -> Option<&RawBytes> {
        self.get("qop")
    }
    pub fn nc(&self) -> Option<&RawBytes> {
        self.get("nc")
    }
    pub fn cnonce(&self) -> Option<&RawBytes> {
        self.get("cnonce")
    }
    pub fn opaque(&self) -> Option<&RawBytes> {
        self.get("opaque")
    }
}

/// The parameters of a `Digest` authorization, if it is one.
pub fn digest_authorization(auth: &Authorization) -> Option<DigestAuthorization> {
    if !auth.is_scheme("digest") {
        return None;
    }
    Some(parse_digest_params(&auth.credentials))
}

/// Parses `name=value` / `name="quoted"` parameters separated by commas. Never fails: what
/// does not parse is kept in `rest`.
fn parse_digest_params(input: &RawBytes) -> DigestAuthorization {
    let s = input.as_slice();
    let b = input.bytes();
    let mut out = DigestAuthorization::default();
    let mut i = 0usize;
    let skip_ws = |mut i: usize| {
        while s.get(i).is_some_and(|&c| is_ws(c) || c == b',') {
            i = i.saturating_add(1);
        }
        i
    };
    loop {
        i = skip_ws(i);
        if i >= s.len() {
            break;
        }
        if out.params.len() >= MAX_DIGEST_PARAMS {
            out.truncated = true;
            break;
        }
        let name_start = i;
        while s.get(i).is_some_and(|&c| crate::head::is_tchar(c)) {
            i = i.saturating_add(1);
        }
        let name_end = i;
        while s.get(i).is_some_and(|&c| is_ws(c)) {
            i = i.saturating_add(1);
        }
        if name_end == name_start || s.get(i) != Some(&b'=') {
            out.malformed = true;
            i = name_start;
            break;
        }
        i = i.saturating_add(1);
        while s.get(i).is_some_and(|&c| is_ws(c)) {
            i = i.saturating_add(1);
        }
        let value_start = i;
        let (value, quoted) = if s.get(i) == Some(&b'"') {
            i = i.saturating_add(1);
            let mut v = Vec::new();
            let mut closed = false;
            while let Some(&c) = s.get(i) {
                i = i.saturating_add(1);
                match c {
                    b'"' => {
                        closed = true;
                        break;
                    }
                    b'\\' => {
                        if let Some(&n) = s.get(i) {
                            v.push(n);
                            i = i.saturating_add(1);
                        }
                    }
                    _ => v.push(c),
                }
            }
            if !closed {
                out.malformed = true;
            }
            (RawBytes::from(v), true)
        } else {
            while s.get(i).is_some_and(|&c| c != b',' && !is_ws(c)) {
                i = i.saturating_add(1);
            }
            (
                RawBytes(b.slice(value_start.min(s.len())..i.min(s.len()))),
                false,
            )
        };
        out.params.push(DigestParam {
            name: RawBytes(b.slice(name_start.min(s.len())..name_end.min(s.len()))),
            value,
            raw: RawBytes(b.slice(value_start.min(s.len())..i.min(s.len()))),
            quoted,
        });
        // After a value: whitespace, then a comma or the end.
        let after = skip_ws(i);
        if after < s.len() && !s.get(i..after).is_some_and(|r| r.contains(&b',')) {
            out.malformed = true;
            i = after;
            break;
        }
        i = after;
    }
    out.rest = RawBytes(b.slice(i.min(s.len())..));
    out
}

/// The credential of a `Digest` authorization, if it is one.
///
/// `secret` is a [`CapturedSecret::ChallengeResponse`] with scheme `http-digest-<algorithm>`
/// (lower case; `md5` when absent), `challenge` the text
/// `realm:nonce:method:uri:qop:nc:cnonce` (the inputs of the response computation, `method`
/// from the request line) and `response` the `response` parameter as sent. `domain` is the
/// realm.
pub fn digest_credential(auth: &Authorization, method: &[u8]) -> Option<CapturedCredential> {
    let d = digest_authorization(auth)?;
    let text = |v: Option<&RawBytes>| v.map(|r| String::from_utf8_lossy(r).into_owned());
    let part = |v: Option<&RawBytes>| v.map(|r| r.to_vec()).unwrap_or_default();
    let algorithm = text(d.algorithm()).unwrap_or_else(|| "md5".to_owned());
    let mut challenge = Vec::new();
    for (i, p) in [
        part(d.realm()),
        part(d.nonce()),
        method.to_vec(),
        part(d.uri()),
        part(d.qop()),
        part(d.nc()),
        part(d.cnonce()),
    ]
    .iter()
    .enumerate()
    {
        if i > 0 {
            challenge.push(b':');
        }
        challenge.extend_from_slice(p);
    }
    Some(CapturedCredential {
        mechanism: "digest".to_owned(),
        username: text(d.username()),
        domain: text(d.realm()),
        workstation: None,
        secret: CapturedSecret::ChallengeResponse {
            scheme: format!("http-digest-{}", algorithm.to_ascii_lowercase()),
            challenge,
            response: part(d.response()),
            crackable: None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anomaly::AnomalySink;
    use crate::head::parse_head;
    use bytes::Bytes;

    #[test]
    fn digest_is_parsed() {
        let h = head(
            b"GET /dir/index.html HTTP/1.1\r\nAuthorization: Digest username=\"Mufasa\", realm=\"a \\\"b\\\"\", nonce=\"n1\", uri=\"/dir/index.html\", qop=auth, nc=00000001, cnonce=\"c1\", response=\"6629\", opaque=\"o\"\r\n\r\n",
        );
        let a = authorizations(&h);
        let d = digest_authorization(&a[0]).unwrap();
        assert!(!d.malformed);
        assert_eq!(*d.username().unwrap(), "Mufasa");
        assert_eq!(*d.realm().unwrap(), "a \"b\"");
        assert_eq!(*d.qop().unwrap(), "auth");
        assert_eq!(*d.nc().unwrap(), "00000001");
        assert_eq!(d.params.len(), 9);
        let c = digest_credential(&a[0], b"GET").unwrap();
        assert_eq!(c.username.as_deref(), Some("Mufasa"));
        match c.secret {
            CapturedSecret::ChallengeResponse {
                scheme,
                challenge,
                response,
                ..
            } => {
                assert_eq!(scheme, "http-digest-md5");
                assert_eq!(
                    challenge,
                    b"a \"b\":n1:GET:/dir/index.html:auth:00000001:c1"
                );
                assert_eq!(response, b"6629");
            }
            other => panic!("{other:?}"),
        }
        let bad = parse_digest_params(&RawBytes::from("username=\"x\" garbage"));
        assert!(bad.malformed);
        assert_eq!(bad.params.len(), 1);
        assert_eq!(bad.rest, "garbage");
    }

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
