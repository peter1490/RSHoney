//! Challenge–response proofs computed from candidate honey passwords.
//!
//! A challenge–response exchange never shows the password, so the scanner cannot verify an
//! envelope in it. Instead it recomputes the response from each candidate honey password it
//! can name (the registry's active set, and passwords re-sealed from a honey user name of the
//! same kind) and compares. Supported schemes, by the `scheme` string engines put in
//! `CapturedSecret::ChallengeResponse`:
//!
//! | scheme | challenge | response |
//! |---|---|---|
//! | `cram-md5` (RFC 2195) | server challenge | hex HMAC-MD5(password, challenge) |
//! | `apop` (RFC 1939) | banner timestamp | hex MD5(timestamp ‖ password) |
//! | `ntlmv2`, `netntlmv2` (MS-NLMP) | 8-byte server challenge | NTProofStr ‖ blob |
//! | `mysql_native_password` | 20-byte scramble | SHA1(p) ⊕ SHA1(scramble ‖ SHA1(SHA1(p))) |
//! | `caching_sha2_password` | 20-byte scramble | SHA256(p) ⊕ SHA256(SHA256(SHA256(p)) ‖ scramble) |
//! | `postgres-md5` | 4-byte salt | `md5` ‖ hex MD5(hex MD5(p ‖ user) ‖ salt) |
//!
//! Everything compares in constant time per candidate and never fails on malformed input.

use hmac::{Hmac, KeyInit, Mac};
use md4::Md4;
use md5::Md5;
use rsh_base::CapturedCredential;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Whether this module knows `scheme`.
pub(crate) fn supported(scheme: &str) -> bool {
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "cram-md5"
            | "apop"
            | "ntlmv2"
            | "netntlmv2"
            | "mysql_native_password"
            | "caching_sha2_password"
            | "postgres-md5"
    )
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn hex_eq(expected: &[u8], response: &[u8]) -> bool {
    let lower: Vec<u8> = response
        .iter()
        .map(u8::to_ascii_lowercase)
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    ct_eq(hex::encode(expected).as_bytes(), &lower)
}

fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let Ok(mut m) = <Hmac<Md5> as KeyInit>::new_from_slice(key) else {
        return Vec::new();
    };
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().to_vec()
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn ntlmv2(password: &str, cred: &CapturedCredential, challenge: &[u8], response: &[u8]) -> bool {
    let (Some(proof), Some(blob)) = (response.get(..16), response.get(16..)) else {
        return false;
    };
    if challenge.len() != 8 || blob.is_empty() {
        return false;
    }
    let nt = Md4::digest(utf16le(password));
    let user = cred.username.as_deref().unwrap_or_default().to_uppercase();
    let domain = cred.domain.as_deref().unwrap_or_default();
    let mut domains = vec![domain.to_owned(), domain.to_uppercase(), String::new()];
    domains.dedup();
    domains.iter().any(|d| {
        let mut ident = utf16le(&user);
        ident.extend(utf16le(d));
        let owf = hmac_md5(&nt, &[&ident]);
        ct_eq(&hmac_md5(&owf, &[challenge, blob]), proof)
    })
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

fn mysql_native(password: &str, challenge: &[u8], response: &[u8]) -> bool {
    if password.is_empty() {
        return response.is_empty();
    }
    let h1 = Sha1::digest(password.as_bytes());
    let h2 = Sha1::digest(h1);
    let mut m = Sha1::new();
    m.update(challenge);
    m.update(h2);
    ct_eq(&xor(&h1, &m.finalize()), response)
}

fn caching_sha2(password: &str, challenge: &[u8], response: &[u8]) -> bool {
    if password.is_empty() {
        return response.is_empty();
    }
    let h1 = Sha256::digest(password.as_bytes());
    let h2 = Sha256::digest(h1);
    let mut m = Sha256::new();
    m.update(h2);
    m.update(challenge);
    ct_eq(&xor(&h1, &m.finalize()), response)
}

fn postgres_md5(password: &str, cred: &CapturedCredential, salt: &[u8], response: &[u8]) -> bool {
    let user = cred.username.as_deref().unwrap_or_default();
    let mut inner = Md5::new();
    inner.update(password.as_bytes());
    inner.update(user.as_bytes());
    let mut outer = Md5::new();
    outer.update(hex::encode(inner.finalize()).as_bytes());
    outer.update(salt);
    let expected = format!("md5{}", hex::encode(outer.finalize()));
    let resp = response.strip_suffix(b"\0").unwrap_or(response);
    ct_eq(expected.as_bytes(), resp)
}

/// Whether `response` to `challenge` under `scheme` was computed from `password`.
pub(crate) fn verify(
    scheme: &str,
    password: &str,
    cred: &CapturedCredential,
    challenge: &[u8],
    response: &[u8],
) -> bool {
    match scheme.to_ascii_lowercase().as_str() {
        "cram-md5" => hex_eq(&hmac_md5(password.as_bytes(), &[challenge]), response),
        "apop" => {
            let mut m = Md5::new();
            m.update(challenge);
            m.update(password.as_bytes());
            hex_eq(&m.finalize(), response)
        }
        "ntlmv2" | "netntlmv2" => ntlmv2(password, cred, challenge, response),
        "mysql_native_password" => mysql_native(password, challenge, response),
        "caching_sha2_password" => caching_sha2(password, challenge, response),
        "postgres-md5" => postgres_md5(password, cred, challenge, response),
        _ => false,
    }
}
