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
//! | `ntlmv1`, `ntlmv1-ess`, `lm` (MS-NLMP) | 8-byte server challenge | `LM ‖ NT` (48 bytes) or one 24-byte response |
//! | `scram-sha-1`, `-256`, `-512`, each also `-plus` (RFC 5802) | AuthMessage, or its first two messages | proof, or the client-final message |
//! | `http-digest-<algorithm>` (RFC 7616) | `realm:nonce:METHOD:uri:qop:nc:cnonce` | hex response |
//! | `kerberos-pa-enc-timestamp-<etype>` (RFC 3962, 4757, 8009) | salt | cipher text |
//!
//! Everything compares in constant time per candidate and never fails on malformed input.
//! Some candidates are expensive, and some exchanges cannot be checked at all: [`plan`] says
//! both, so that the scanner can bound the work and report what it did not try.

mod digest;
mod kerberos;
mod netntlm;
mod scram;

use crate::scanner::NotTried;
use hmac::{Hmac, KeyInit, Mac};
use md4::Md4;
use md5::Md5;
use rsh_base::CapturedCredential;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Prefix of the Kerberos encrypted-timestamp schemes; the encryption type follows.
const KERBEROS: &str = "kerberos-pa-enc-timestamp-";
/// Prefix of the HTTP Digest schemes; the algorithm follows.
const DIGEST: &str = "http-digest-";
/// Prefix of the SCRAM schemes; the hash follows.
const SCRAM: &str = "scram-";

fn scram_hash(rest: &str) -> &str {
    rest.strip_suffix("-plus").unwrap_or(rest)
}

/// Whether this module knows `scheme`.
pub(crate) fn supported(scheme: &str) -> bool {
    let scheme = scheme.to_ascii_lowercase();
    matches!(
        scheme.as_str(),
        "cram-md5"
            | "apop"
            | "ntlmv2"
            | "netntlmv2"
            | "mysql_native_password"
            | "caching_sha2_password"
            | "postgres-md5"
            | "ntlmv1"
            | "ntlmv1-ess"
            | "lm"
    ) || scheme
        .strip_prefix(SCRAM)
        .is_some_and(|h| matches!(scram_hash(h), "sha-1" | "sha-256" | "sha-512"))
        || scheme.strip_prefix(DIGEST).is_some_and(|a| {
            matches!(
                a.strip_suffix("-sess").unwrap_or(a),
                "md5" | "sha" | "sha-256" | "sha-512" | "sha-512-256"
            )
        })
        || scheme.strip_prefix(KERBEROS).is_some_and(|e| {
            matches!(
                e,
                "rc4-hmac"
                    | "aes128-cts-hmac-sha1-96"
                    | "aes256-cts-hmac-sha1-96"
                    | "aes128-cts-hmac-sha256-128"
                    | "aes256-cts-hmac-sha384-192"
            )
        })
}

/// What checking one candidate password against an exchange takes.
pub(crate) struct Plan {
    /// Hash rounds: the iterations of a key derivation, or the ways a capture splits into its
    /// fields; 1 for the rest.
    pub cost: u64,
    /// Why no candidate can be ruled out: the exchange has a shape, a size or a parameter
    /// this module does not compute, so only part of it, or none, is tried.
    pub gap: Option<NotTried>,
    /// Kerberos AES: the iteration counts a candidate is derived with.
    pub iterations: Vec<u32>,
}

impl Plan {
    fn new(cost: u64, gap: Option<NotTried>) -> Self {
        Self {
            cost,
            gap,
            iterations: Vec::new(),
        }
    }
}

/// The [`Plan`] for a supported scheme. `kerberos_iterations` are tried besides the default
/// count of a Kerberos AES type.
pub(crate) fn plan(
    scheme: &str,
    cred: &CapturedCredential,
    challenge: &[u8],
    kerberos_iterations: &[u32],
) -> Plan {
    let scheme = scheme.to_ascii_lowercase();
    if scheme.starts_with(SCRAM) {
        return match scram::iterations(challenge) {
            Ok(n) => Plan::new(
                u64::from(n),
                scram::ambiguous(challenge).then_some(NotTried::ScramServerFirst),
            ),
            Err(why) => Plan::new(1, Some(why)),
        };
    }
    if scheme.starts_with(DIGEST) {
        return digest::plan(cred.domain.as_deref(), challenge);
    }
    if let Some(etype) = scheme.strip_prefix(KERBEROS) {
        let iterations = kerberos::counts(etype, kerberos_iterations);
        let cost = iterations.iter().map(|n| u64::from(*n)).sum::<u64>().max(1);
        return Plan {
            cost,
            gap: None,
            iterations,
        };
    }
    Plan::new(1, None)
}

/// How many derivations `password` takes under `scheme`, and why it may not be provable.
pub(crate) fn candidate(scheme: &str, password: &str) -> (u64, Option<NotTried>) {
    let scheme = scheme.to_ascii_lowercase();
    if scheme.starts_with(SCRAM) {
        return (scram::forms(password).count() as u64, None);
    }
    let unwritable = scheme == "lm" && !password.is_ascii();
    (1, unwritable.then_some(NotTried::LmPassword))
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
    let user = cred.username.as_deref().unwrap_or_default();
    let domain = cred.domain.as_deref().unwrap_or_default();
    // MS-NLMP writes `Uppercase(User)`. Windows maps one character to one; clients built on
    // a full case mapping (impacket calls Python's `str.upper`) turn `ß` into `SS`.
    let mut users = vec![upcase(user), user.to_uppercase()];
    users.dedup();
    let mut domains = vec![
        domain.to_owned(),
        upcase(domain),
        domain.to_uppercase(),
        String::new(),
    ];
    domains.dedup();
    users.iter().any(|u| {
        domains.iter().any(|d| {
            let mut ident = utf16le(u);
            ident.extend(utf16le(d));
            let owf = hmac_md5(&nt, &[&ident]);
            ct_eq(&hmac_md5(&owf, &[challenge, blob]), proof)
        })
    })
}

/// Upper case, one character for one: a character whose upper case takes several stays.
fn upcase(s: &str) -> String {
    s.chars()
        .map(|c| {
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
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
/// `iterations` are those of the exchange's [`Plan`].
pub(crate) fn verify(
    scheme: &str,
    password: &str,
    cred: &CapturedCredential,
    challenge: &[u8],
    response: &[u8],
    iterations: &[u32],
) -> bool {
    let scheme = scheme.to_ascii_lowercase();
    if let Some(hash) = scheme.strip_prefix(SCRAM) {
        return scram::verify(scram_hash(hash), password, challenge, response);
    }
    if let Some(algorithm) = scheme.strip_prefix(DIGEST) {
        let user = cred.username.as_deref().unwrap_or_default();
        let realm = cred.domain.as_deref();
        return digest::verify(algorithm, user, realm, password, challenge, response);
    }
    if let Some(etype) = scheme.strip_prefix(KERBEROS) {
        return kerberos::verify(etype, password, challenge, response, iterations);
    }
    match scheme.as_str() {
        "ntlmv1" => netntlm::v1(password, challenge, response),
        "ntlmv1-ess" => netntlm::v1_ess(password, challenge, response),
        "lm" => netntlm::lm(password, challenge, response),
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

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::CapturedSecret;
    use serde::Deserialize;

    /// One exchange of `tests/fixtures/vectors.json` (`make_vectors.py`).
    #[derive(Deserialize)]
    struct Vector {
        scheme: String,
        username: Option<String>,
        domain: Option<String>,
        password: String,
        challenge: String,
        response: String,
        source: String,
        /// Kerberos: a string-to-key iteration count that is not the default.
        #[serde(default)]
        iterations: Option<u32>,
    }

    #[derive(Deserialize)]
    struct File {
        challenges: Vec<Vector>,
    }

    fn check(v: &Vector, password: &str, challenge: &[u8], response: &[u8]) -> bool {
        let cred = CapturedCredential {
            mechanism: v.scheme.clone(),
            username: v.username.clone(),
            domain: v.domain.clone(),
            workstation: None,
            secret: CapturedSecret::None,
        };
        let extra: Vec<u32> = v.iterations.into_iter().collect();
        let plan = plan(&v.scheme, &cred, challenge, &extra);
        verify(
            &v.scheme,
            password,
            &cred,
            challenge,
            response,
            &plan.iterations,
        )
    }

    /// Exchanges written by client libraries that share no code with this module are proven
    /// by their password and by no other, and no damaged response is accepted.
    #[test]
    fn exchanges_from_reference_clients_are_verified() {
        let challenges: Vec<Vector> = [
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/vectors.json"
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/vectors-extra.json"
            )),
        ]
        .iter()
        .flat_map(|text| {
            serde_json::from_str::<File>(text)
                .expect("vectors")
                .challenges
        })
        .collect();
        assert!(challenges.len() >= 100);
        let mut wrong = Vec::new();
        for v in &challenges {
            let challenge = hex::decode(&v.challenge).expect("challenge");
            let response = hex::decode(&v.response).expect("response");
            let what = format!("{} {:?} ({})", v.scheme, v.password, v.source);
            if !supported(&v.scheme) {
                wrong.push(format!("unsupported: {what}"));
                continue;
            }
            if !check(v, &v.password, &challenge, &response) {
                wrong.push(format!("not proven: {what}"));
                continue;
            }
            let other = format!("x{}", v.password);
            assert!(!check(v, &other, &challenge, &response), "{what}");
            // LM keeps 14 characters: a longer ending changes nothing past them.
            if v.scheme != "lm" || v.password.len() < 14 {
                let other = format!("{}x", v.password);
                assert!(!check(v, &other, &challenge, &response), "{what}");
            }
            for cut in [0, response.len() / 2, response.len().saturating_sub(2)] {
                assert!(
                    !check(v, &v.password, &challenge, &response[..cut]),
                    "{what} cut at {cut}"
                );
            }
        }
        wrong.sort();
        assert!(
            wrong.is_empty(),
            "{}: {:#?}",
            wrong.len(),
            &wrong[..wrong.len().min(30)]
        );
    }
}
