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
