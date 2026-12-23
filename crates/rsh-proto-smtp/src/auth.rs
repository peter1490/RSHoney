//! SASL payload helpers (PLAIN, LOGIN, CRAM-MD5). Multi-leg mechanisms are delegated to
//! [`rsh_base::TokenExchange`] and never parsed here.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use rsh_base::CapturedSecret;

use crate::command::trim_ws;

/// Decodes a base64 SASL response. `=` is the explicit empty response (RFC 4954).
pub(crate) fn decode_b64(s: &[u8]) -> Result<Vec<u8>, ()> {
    let s = trim_ws(s);
    if s == b"=" {
        return Ok(Vec::new());
    }
    STANDARD.decode(s).map_err(|_| ())
}

/// Encodes bytes for a 334 challenge.
pub(crate) fn encode_b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}

/// `authzid NUL authcid NUL passwd` (RFC 4616).
pub(crate) struct PlainResponse {
    pub authzid: Vec<u8>,
    pub authcid: Vec<u8>,
    pub password: Vec<u8>,
}

/// Splits a PLAIN response. `None` if it does not have exactly three fields.
pub(crate) fn parse_plain(b: &[u8]) -> Option<PlainResponse> {
    let mut parts = b.split(|&x| x == 0);
    let authzid = parts.next()?.to_vec();
    let authcid = parts.next()?.to_vec();
    let password = parts.next()?.to_vec();
    if parts.next().is_some() {
        return None;
    }
    Some(PlainResponse {
        authzid,
        authcid,
        password,
    })
}

/// A password as captured: text when it is UTF-8, bytes otherwise.
pub(crate) fn secret_from_bytes(b: Vec<u8>) -> CapturedSecret {
    match String::from_utf8(b) {
        Ok(password) => CapturedSecret::Plaintext { password },
        Err(e) => CapturedSecret::PlaintextBytes {
            password: e.into_bytes(),
        },
    }
}

/// Lossy text of a user-name field.
pub(crate) fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Splits a CRAM-MD5 response `user SP digest` at the last space.
pub(crate) fn split_cram(b: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match b.iter().rposition(|&x| x == b' ') {
        Some(i) => {
            let (u, d) = b.split_at(i);
            (u.to_vec(), d.get(1..).unwrap_or(&[]).to_vec())
        }
        None => (b.to_vec(), Vec::new()),
    }
}

/// A bearer-token response (XOAUTH2 or OAUTHBEARER).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct OAuthResponse {
    /// `user=` (XOAUTH2) or the GS2 `a=` authorisation identity (OAUTHBEARER).
    pub user: Option<Vec<u8>>,
    /// The token after `auth=Bearer `.
    pub token: Option<Vec<u8>>,
    /// `host=` and `port=` (OAUTHBEARER), as sent.
    pub host: Option<Vec<u8>>,
    pub port: Option<Vec<u8>>,
}

/// Value of `key=` in a `^A`-separated key/value list.
fn kv_fields(b: &[u8], out: &mut OAuthResponse) {
    for field in b.split(|&x| x == 0x01) {
        let Some(eq) = field.iter().position(|&x| x == b'=') else {
            continue;
        };
        let (k, v) = field.split_at(eq);
        let v = v.get(1..).unwrap_or(&[]);
        if k.eq_ignore_ascii_case(b"user") {
            out.user = Some(v.to_vec());
        } else if k.eq_ignore_ascii_case(b"auth") {
            let token = match v.iter().position(|&x| x == b' ') {
                Some(sp)
                    if v.get(..sp)
                        .is_some_and(|s| s.eq_ignore_ascii_case(b"Bearer")) =>
                {
                    trim_ws(v.get(sp + 1..).unwrap_or(&[]))
                }
                _ => v,
            };
            out.token = Some(token.to_vec());
        } else if k.eq_ignore_ascii_case(b"host") {
            out.host = Some(v.to_vec());
        } else if k.eq_ignore_ascii_case(b"port") {
            out.port = Some(v.to_vec());
        }
    }
}

/// Parses `user=<u>^Aauth=Bearer <t>^A^A`. `None` when no `auth=` field is present.
pub(crate) fn parse_xoauth2(b: &[u8]) -> Option<OAuthResponse> {
    let mut out = OAuthResponse::default();
    kv_fields(b, &mut out);
    out.token.is_some().then_some(out)
}

/// Parses an RFC 7628 client response: `gs2-header ^A kvpairs ^A`. The GS2 header is
/// `n,a=<authzid>,` (or `y,`/`p=…`). `None` when it does not have that shape.
pub(crate) fn parse_oauthbearer(b: &[u8]) -> Option<OAuthResponse> {
    let sep = b.iter().position(|&x| x == 0x01)?;
    let (gs2, rest) = b.split_at(sep);
    let mut parts = gs2.split(|&x| x == b',');
    let flag = parts.next()?;
    if !matches!(flag.first(), Some(b'n' | b'y' | b'p')) {
        return None;
    }
    let mut out = OAuthResponse::default();
    for p in parts {
        if let Some(a) = p.strip_prefix(b"a=") {
            out.user = Some(a.to_vec());
        }
    }
    kv_fields(rest.get(1..).unwrap_or(&[]), &mut out);
    out.token.is_some().then_some(out)
}

/// Hex HMAC-MD5 of `challenge` keyed with `password` (RFC 2195).
pub(crate) fn cram_md5_digest(password: &[u8], challenge: &[u8]) -> Option<String> {
    let mut mac = <Hmac<Md5> as KeyInit>::new_from_slice(password).ok()?;
    mac.update(challenge);
    Some(hex::encode(mac.finalize().into_bytes()))
}

/// Line for an offline cracker (hashcat mode 16400, `$cram_md5$<b64 challenge>$<b64 response>`).
pub(crate) fn cram_crackable(challenge: &[u8], response: &[u8]) -> String {
    format!(
        "$cram_md5${}${}",
        encode_b64(challenge),
        encode_b64(response)
    )
}

/// The user and the secret in a SASL response that is not acted on (mechanism not offered,
/// wrong state), for the mechanisms that send the secret itself.
pub(crate) fn carried_secret(mech: &str, response: &[u8]) -> Option<(Option<String>, Vec<u8>)> {
    let oauth = |r: OAuthResponse| Some((r.user.as_deref().map(text), r.token?));
    match mech {
        "PLAIN" => parse_plain(response).map(|p| (Some(text(&p.authcid)), p.password)),
        "XOAUTH2" => parse_xoauth2(response).and_then(oauth),
        "OAUTHBEARER" => parse_oauthbearer(response).and_then(oauth),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2195_example() {
        // RFC 2195 §2 example.
        let challenge = b"<1896.697170952@postoffice.reston.mci.net>";
        let d = cram_md5_digest(b"tanstaaftanstaaf", challenge).unwrap();
        assert_eq!(d, "b913a602c7eda7a495b4e6e7334d3890");
    }

    #[test]
    fn plain_split() {
        let p = parse_plain(b"\0alice\0pw").unwrap();
        assert!(p.authzid.is_empty());
        assert_eq!(p.authcid, b"alice");
        assert_eq!(p.password, b"pw");
        assert!(parse_plain(b"alice\0pw").is_none());
        assert!(parse_plain(b"a\0b\0c\0d").is_none());
    }

    #[test]
    fn b64() {
        assert_eq!(decode_b64(b"=").unwrap(), b"");
        assert!(decode_b64(b"!!").is_err());
        assert_eq!(decode_b64(b"YWJj ").unwrap(), b"abc");
    }

    #[test]
    fn cram_split() {
        let (u, d) = split_cram(b"tim b913a602");
        assert_eq!(u, b"tim");
        assert_eq!(d, b"b913a602");
    }
}
