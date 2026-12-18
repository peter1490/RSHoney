//! Server side of SCRAM-SHA-256 and SCRAM-SHA-256-PLUS (RFC 5802, RFC 7677) as PostgreSQL
//! uses it, plus the MD5 and clear-text password helpers.
//!
//! Message parsing is strict (every malformation is a [`ScramError`]) and never panics.

use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest as _, Md5};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Why a SCRAM exchange failed before the proof was checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScramError {
    /// The message does not follow the SCRAM grammar.
    Malformed,
    /// The client sent an authorisation identity.
    AuthzidUnsupported,
    /// Channel-binding flag inconsistent with the mechanism or with what the server offered.
    BindingNegotiation,
    /// Channel-binding data differs from the expected value.
    BindingMismatch,
    /// The nonce in the final message is not the combined nonce.
    NonceMismatch,
}

/// Channel-binding flag of the GS2 header.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "flag", rename_all = "snake_case")]
pub enum Cbind {
    /// `n`: the client does not support binding.
    None,
    /// `y`: the client supports binding but thinks the server does not.
    ClientSupports,
    /// `p=<name>`: the client requires binding of type `name`.
    Required {
        /// Binding type (`tls-server-end-point`…).
        name: String,
    },
}

/// Parsed client-first-message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientFirst {
    /// Channel-binding flag.
    pub cbind: Cbind,
    /// Authorisation identity, if any.
    pub authzid: Option<String>,
    /// GS2 header as sent (`n,,`).
    pub gs2_header: String,
    /// `client-first-message-bare` as sent.
    pub bare: String,
    /// User name inside the message (PostgreSQL ignores it).
    pub username: String,
    /// Client nonce.
    pub nonce: String,
}

fn printable_nonce(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b',')
}

/// Parses a client-first-message.
pub fn parse_client_first(data: &[u8]) -> Result<ClientFirst, ScramError> {
    let s = std::str::from_utf8(data).map_err(|_| ScramError::Malformed)?;
    let mut it = s.splitn(3, ',');
    let flag = it.next().ok_or(ScramError::Malformed)?;
    let authz = it.next().ok_or(ScramError::Malformed)?;
    let bare = it.next().ok_or(ScramError::Malformed)?;
    let cbind = match flag {
        "n" => Cbind::None,
        "y" => Cbind::ClientSupports,
        f => match f.strip_prefix("p=") {
            Some(name) if !name.is_empty() => Cbind::Required {
                name: name.to_owned(),
            },
            _ => return Err(ScramError::Malformed),
        },
    };
    let authzid = if authz.is_empty() {
        None
    } else {
        Some(
            authz
                .strip_prefix("a=")
                .ok_or(ScramError::Malformed)?
                .to_owned(),
        )
    };
    let gs2_header = format!("{flag},{authz},");
    let mut attrs = bare.split(',');
    let first = attrs.next().ok_or(ScramError::Malformed)?;
    // A reserved `m=` extension is not supported by any server; treat as malformed.
    let username = first
        .strip_prefix("n=")
        .ok_or(ScramError::Malformed)?
        .to_owned();
    let nonce = attrs
        .next()
        .and_then(|a| a.strip_prefix("r="))
        .ok_or(ScramError::Malformed)?
        .to_owned();
    if !printable_nonce(&nonce) {
        return Err(ScramError::Malformed);
    }
    // Optional extensions must still be `attr=value` (RFC 5802 `attr-val`).
    for ext in attrs {
        let b = ext.as_bytes();
        if !(b.first().is_some_and(u8::is_ascii_alphabetic) && b.get(1) == Some(&b'=')) {
            return Err(ScramError::Malformed);
        }
    }
    Ok(ClientFirst {
        cbind,
        authzid,
        gs2_header,
        bare: bare.to_owned(),
        username,
        nonce,
    })
}

/// Builds the server-first-message.
pub fn server_first(
    client_nonce: &str,
    server_nonce: &str,
    salt: &[u8],
    iterations: u32,
) -> String {
    format!(
        "r={client_nonce}{server_nonce},s={},i={iterations}",
        b64(salt)
    )
}

/// Parsed client-final-message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientFinal {
    /// Decoded `c=` attribute: GS2 header plus channel-binding data.
    pub channel_binding: Vec<u8>,
    /// Combined nonce.
    pub nonce: String,
    /// Client proof.
    pub proof: Vec<u8>,
    /// The message without `,p=…` (part of the AuthMessage).
    pub without_proof: String,
}

/// Parses a client-final-message.
pub fn parse_client_final(data: &[u8]) -> Result<ClientFinal, ScramError> {
    let s = std::str::from_utf8(data).map_err(|_| ScramError::Malformed)?;
    let idx = s.rfind(",p=").ok_or(ScramError::Malformed)?;
    let (without_proof, proof_part) = s.split_at(idx);
    let proof = unb64(proof_part.get(3..).unwrap_or_default())?;
    let mut attrs = without_proof.split(',');
    let c = attrs
        .next()
        .and_then(|a| a.strip_prefix("c="))
        .ok_or(ScramError::Malformed)?;
    let channel_binding = unb64(c)?;
    let nonce = attrs
        .next()
        .and_then(|a| a.strip_prefix("r="))
        .ok_or(ScramError::Malformed)?
        .to_owned();
    for a in attrs {
        // Extensions are allowed by the grammar and ignored.
        if a.len() < 2 || a.as_bytes().get(1) != Some(&b'=') {
            return Err(ScramError::Malformed);
        }
    }
    if proof.len() != 32 {
        return Err(ScramError::Malformed);
    }
    Ok(ClientFinal {
        channel_binding,
        nonce,
        proof,
        without_proof: without_proof.to_owned(),
    })
}

/// The AuthMessage signed by both sides.
pub fn auth_message(
    client_first_bare: &str,
    server_first: &str,
    client_final_without_proof: &str,
) -> String {
    format!("{client_first_bare},{server_first},{client_final_without_proof}")
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(mut m) = <HmacSha256 as KeyInit>::new_from_slice(key) {
        m.update(data);
        out.copy_from_slice(&m.finalize().into_bytes());
    }
    out
}

/// PBKDF2-HMAC-SHA-256 with one output block (32 bytes): SCRAM's `Hi()`.
pub fn salted_password(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut first = Vec::with_capacity(salt.len() + 4);
    first.extend_from_slice(salt);
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac(password, &first);
    let mut t = u;
    for _ in 1..iterations {
        u = hmac(password, &u);
        for (a, b) in t.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    t
}

/// SASLprep (RFC 4013) of a password, as SCRAM prepares it before `Hi()`: the prepared
/// UTF-8 bytes, or the input unchanged when it is not UTF-8 or SASLprep refuses it (the
/// fallback PostgreSQL and libpq use, so such passwords still verify).
pub fn saslprep(password: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    use std::borrow::Cow;
    let Ok(s) = std::str::from_utf8(password) else {
        return Cow::Borrowed(password);
    };
    if s.is_ascii() {
        return Cow::Borrowed(password);
    }
    match stringprep::saslprep(s) {
        Ok(Cow::Borrowed(_)) => Cow::Borrowed(password),
        Ok(Cow::Owned(p)) => Cow::Owned(p.into_bytes()),
        Err(_) => Cow::Borrowed(password),
    }
}

/// Keys derived from a password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScramKeys {
    /// `H(ClientKey)`.
    pub stored_key: [u8; 32],
    /// `HMAC(SaltedPassword, "Server Key")`.
    pub server_key: [u8; 32],
}

/// Derives the stored and server keys.
pub fn keys(password: &[u8], salt: &[u8], iterations: u32) -> ScramKeys {
    let sp = salted_password(password, salt, iterations);
    let client_key = hmac(&sp, b"Client Key");
    let stored_key: [u8; 32] = sha2::Sha256::digest(client_key).into();
    ScramKeys {
        stored_key,
        server_key: hmac(&sp, b"Server Key"),
    }
}

/// Checks a client proof. Returns the server signature when it is valid.
pub fn verify_proof(k: &ScramKeys, auth_message: &[u8], proof: &[u8]) -> Option<[u8; 32]> {
    if proof.len() != 32 {
        return None;
    }
    let client_sig = hmac(&k.stored_key, auth_message);
    let mut client_key = [0u8; 32];
    for (i, b) in client_key.iter_mut().enumerate() {
        *b = proof.get(i).copied().unwrap_or(0) ^ client_sig.get(i).copied().unwrap_or(0);
    }
    let computed: [u8; 32] = sha2::Sha256::digest(client_key).into();
    if !constant_time_eq(&computed, &k.stored_key) {
        return None;
    }
    Some(hmac(&k.server_key, auth_message))
}

/// The per-user salt: `HMAC-SHA-256(seed, user)` cut to `len` bytes (extended by counter
/// blocks beyond 32).
pub fn user_salt(seed: &[u8], user: &str, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u32;
    while out.len() < len {
        let mut data = user.as_bytes().to_vec();
        data.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hmac(seed, &data));
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Standard base64.
pub fn b64(d: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(d)
}

fn unb64(s: &str) -> Result<Vec<u8>, ScramError> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|_| ScramError::Malformed)
}

/// PostgreSQL MD5 response for `password`, `user` and `salt`: `"md5" + hex(md5(hex(md5(password
/// + user)) + salt))`.
pub fn md5_response(password: &[u8], user: &[u8], salt: &[u8; 4]) -> String {
    let mut h = Md5::new();
    h.update(password);
    h.update(user);
    let inner = hex::encode(h.finalize());
    let mut h = Md5::new();
    h.update(inner.as_bytes());
    h.update(salt);
    format!("md5{}", hex::encode(h.finalize()))
}

/// The `hashcat -m 11100` / John `postgres` line for a captured MD5 exchange:
/// `$postgres$<user>*<salt hex>*<hash hex>`.
pub fn md5_crackable(user: &str, salt: &[u8; 4], response: &[u8]) -> Option<String> {
    let r = std::str::from_utf8(response).ok()?;
    let h = r.strip_prefix("md5")?;
    if h.len() != 32 || !h.bytes().all(|b| b.is_ascii_hexdigit()) || user.contains('*') {
        return None;
    }
    Some(format!(
        "$postgres${user}*{}*{}",
        hex::encode(salt),
        h.to_ascii_lowercase()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7677 section 3 test vector (user "user", password "pencil"), checked independently
    // with Python's hashlib.pbkdf2_hmac and hmac modules.
    const CF: &str = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
    const SF: &str =
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    const CFIN: &str = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const SFIN: &str = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

    #[test]
    fn rfc7677_vector() {
        let cf = parse_client_first(CF.as_bytes()).unwrap();
        assert_eq!(cf.cbind, Cbind::None);
        assert_eq!(cf.gs2_header, "n,,");
        assert_eq!(cf.nonce, "rOprNGfwEbeRWgbNEkqO");
        let salt = base64::engine::general_purpose::STANDARD
            .decode("W22ZaJ0SNY7soEsUEjb6gQ==")
            .unwrap();
        let sf = server_first(&cf.nonce, "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0", &salt, 4096);
        assert_eq!(sf, SF);
        let fin = parse_client_final(CFIN.as_bytes()).unwrap();
        assert_eq!(fin.channel_binding, b"n,,");
        let am = auth_message(&cf.bare, &sf, &fin.without_proof);
        let k = keys(b"pencil", &salt, 4096);
        let sig = verify_proof(&k, am.as_bytes(), &fin.proof).expect("valid proof");
        assert_eq!(format!("v={}", b64(&sig)), SFIN);
        let wrong = keys(b"pencil2", &salt, 4096);
        assert!(verify_proof(&wrong, am.as_bytes(), &fin.proof).is_none());
    }

    #[test]
    fn malformed_messages() {
        for bad in [
            &b""[..],
            b"x,,n=u,r=abc",
            b"p,,n=u,r=abc",
            b"n,z,n=u,r=abc",
            b"n,,u,r=abc",
            b"n,,n=u",
            b"n,,n=u,r=a,b",
            b"\xff,,n=u,r=a",
        ] {
            assert_eq!(
                parse_client_first(bad).err(),
                Some(ScramError::Malformed),
                "{bad:?}"
            );
        }
        let a = parse_client_first(b"p=tls-server-end-point,a=admin,n=,r=abc").unwrap();
        assert_eq!(a.authzid.as_deref(), Some("admin"));
        assert_eq!(
            a.cbind,
            Cbind::Required {
                name: "tls-server-end-point".into()
            }
        );
        assert!(parse_client_final(b"c=biws,r=x").is_err());
        assert!(parse_client_final(b"c=biws,r=x,p=AAAA").is_err());
        assert!(parse_client_final(b"c=!!,r=x,p=AAAA").is_err());
    }

    #[test]
    fn md5_vector() {
        // Computed independently with Python hashlib: md5(hex(md5(b"secret"+b"postgres"))+salt).
        let r = md5_response(b"secret", b"postgres", &[1, 2, 3, 4]);
        assert_eq!(r, "md5bb41a296aab6baccb36ff243a562abff");
        assert_eq!(
            md5_crackable("postgres", &[1, 2, 3, 4], r.as_bytes()).as_deref(),
            Some("$postgres$postgres*01020304*bb41a296aab6baccb36ff243a562abff")
        );
        assert!(md5_crackable("a*b", &[0; 4], r.as_bytes()).is_none());
        assert!(md5_crackable("a", &[0; 4], b"plain").is_none());
    }

    #[test]
    fn salts_are_stable_and_distinct() {
        let a = user_salt(b"0123456789abcdef", "alice", 16);
        assert_eq!(a, user_salt(b"0123456789abcdef", "alice", 16));
        assert_ne!(a, user_salt(b"0123456789abcdef", "bob", 16));
        assert_eq!(user_salt(b"k", "x", 40).len(), 40);
    }
}
