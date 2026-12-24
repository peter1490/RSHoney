//! SCRAM client proofs (RFC 5802, RFC 7677).
//!
//! Engines capture them in two shapes, both read here:
//! * the whole AuthMessage as challenge and the decoded proof as response;
//! * `client-first-bare,server-first` as challenge and the client-final message
//!   (`c=…,r=…,p=…`) as response.
//!
//! A password is tried as it is and, where SASLprep (RFC 4013) changes it, in its prepared
//! form too: clients differ, and PostgreSQL falls back to the raw bytes.

use std::borrow::Cow;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use super::{NotTried, ct_eq, xor};

/// Largest iteration count computed. The count comes from the decoy's own first message.
const MAX_ITERATIONS: u32 = 1_000_000;

/// Salt and iteration count of `client-first-bare,server-first[,…]`. They follow the second
/// nonce: the client may put extensions of any name after the first, and after the count.
fn server_first(challenge: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut parts = challenge.split(|b| *b == b',');
    parts.find(|p| p.starts_with(b"r="))?;
    parts.find(|p| p.starts_with(b"r="))?;
    Some((
        parts.next()?.strip_prefix(b"s=")?,
        parts.next()?.strip_prefix(b"i=")?,
    ))
}

/// Whether the message reads as if it held more than one server message. A client that names
/// its extensions `r`, `s` and `i` makes one up, and then which salt the server sent is not
/// certain.
pub(super) fn ambiguous(challenge: &[u8]) -> bool {
    let parts: Vec<&[u8]> = challenge.split(|b| *b == b',').collect();
    parts
        .windows(3)
        .filter(|w| matches!(w, [r, s, i] if r.starts_with(b"r=") && s.starts_with(b"s=") && i.starts_with(b"i=")))
        .nth(1)
        .is_some()
}

/// The iteration count of an exchange, which is what one derivation costs, or why there is
/// none to compute.
pub(super) fn iterations(challenge: &[u8]) -> Result<u32, NotTried> {
    let count: u64 = server_first(challenge)
        .and_then(|(_, count)| std::str::from_utf8(count).ok())
        .and_then(|count| count.parse().ok())
        .ok_or(NotTried::ScramServerFirst)?;
    u32::try_from(count)
        .ok()
        .filter(|n| (1..=MAX_ITERATIONS).contains(n))
        .ok_or(NotTried::ScramIterations)
}

/// The forms of `password` a client may derive from: as typed, and prepared by SASLprep
/// where that differs.
pub(super) fn forms(password: &str) -> impl Iterator<Item = Cow<'_, str>> {
    let prepared = stringprep::saslprep(password)
        .ok()
        .filter(|p| p.as_ref() != password)
        .map(|p| Cow::Owned(p.into_owned()));
    std::iter::once(Cow::Borrowed(password)).chain(prepared)
}

macro_rules! proof_check {
    ($name:ident, $hash:ty) => {
        fn $name(
            password: &str,
            salt: &[u8],
            rounds: u32,
            auth_message: &[u8],
            proof: &[u8],
        ) -> bool {
            let hmac = |key: &[u8], data: &[u8]| {
                let mut m = <Hmac<$hash> as KeyInit>::new_from_slice(key).ok()?;
                m.update(data);
                Some(m.finalize().into_bytes().to_vec())
            };
            let mut salted = <$hash as Digest>::new().finalize();
            if pbkdf2::pbkdf2::<Hmac<$hash>>(password.as_bytes(), salt, rounds, &mut salted)
                .is_err()
            {
                return false;
            }
            let Some(client_key) = hmac(&salted, b"Client Key") else {
                return false;
            };
            let stored_key = <$hash as Digest>::digest(&client_key);
            hmac(&stored_key, auth_message)
                .is_some_and(|signature| ct_eq(&xor(&client_key, &signature), proof))
        }
    };
}

proof_check!(sha1_proof, Sha1);
proof_check!(sha256_proof, Sha256);
proof_check!(sha512_proof, Sha512);

/// Whether the captured proof was computed from `password`. `hash` is `sha-1`, `sha-256` or
/// `sha-512`.
pub(super) fn verify(hash: &str, password: &str, challenge: &[u8], response: &[u8]) -> bool {
    type Check = fn(&str, &[u8], u32, &[u8], &[u8]) -> bool;
    let (check, size): (Check, usize) = match hash {
        "sha-1" => (sha1_proof, 20),
        "sha-256" => (sha256_proof, 32),
        "sha-512" => (sha512_proof, 64),
        _ => return false,
    };
    let (auth_message, proof) = if response.len() == size || !response.starts_with(b"c=") {
        (challenge.to_vec(), response.to_vec())
    } else {
        let Some(at) = response.windows(3).rposition(|w| w == b",p=") else {
            return false;
        };
        let (without_proof, proof) = response.split_at(at);
        let Some(Ok(proof)) = proof.get(3..).map(|p| STANDARD.decode(p)) else {
            return false;
        };
        ([challenge, b",", without_proof].concat(), proof)
    };
    if proof.len() != size {
        return false;
    }
    let (Some(Ok(salt)), Ok(rounds)) = (
        server_first(challenge).map(|(salt, _)| STANDARD.decode(salt)),
        iterations(challenge),
    ) else {
        return false;
    };
    forms(password).any(|p| check(&p, &salt, rounds, &auth_message, &proof))
}
