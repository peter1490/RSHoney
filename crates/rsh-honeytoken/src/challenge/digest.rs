//! HTTP Digest responses (RFC 7616, and RFC 2069 without `qop`).
//!
//! The HTTP engine captures the challenge as `realm:nonce:METHOD:uri:qop:nc:cnonce`; the
//! realm is also the credential's domain. `qop=auth-int` covers the request body, which the
//! capture does not carry, so it cannot be verified.

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512, Sha512_256};

use super::{NotTried, Plan, ct_eq};

/// Most ways of splitting `nonce:METHOD:uri` tried. A nonce or a URI may hold colons and
/// capitals; each way costs three hashes for each candidate.
const MAX_SPLITS: usize = 64;

struct Fields<'a> {
    realm: &'a [u8],
    /// `nonce:METHOD:uri`.
    head: &'a [u8],
    qop: &'a [u8],
    nc: &'a [u8],
    cnonce: &'a [u8],
}

fn fields<'a>(challenge: &'a [u8], realm: Option<&str>) -> Option<Fields<'a>> {
    // A realm may hold colons: take the one the credential names when it opens the capture.
    let (realm, rest) = match realm.and_then(|r| {
        challenge
            .strip_prefix(r.as_bytes())?
            .strip_prefix(b":")
            .map(|rest| (challenge.get(..r.len()).unwrap_or_default(), rest))
    }) {
        Some(found) => found,
        None => {
            let at = challenge.iter().position(|b| *b == b':')?;
            (challenge.get(..at)?, challenge.get(at + 1..)?)
        }
    };
    let mut tail = rest.rsplitn(4, |b| *b == b':');
    let cnonce = tail.next()?;
    let nc = tail.next()?;
    let qop = tail.next()?;
    let head = tail.next()?;
    Some(Fields {
        realm,
        head,
        qop,
        nc,
        cnonce,
    })
}

/// Lower-case hex of the hash of `parts` joined by colons.
fn hash<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = D::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            h.update(b":");
        }
        h.update(part);
    }
    hex::encode(h.finalize()).into_bytes()
}

fn expected<D: Digest>(
    session: bool,
    user: &str,
    password: &str,
    f: &Fields<'_>,
    nonce: &[u8],
    method_uri: (&[u8], &[u8]),
) -> Vec<u8> {
    let mut a1 = hash::<D>(&[user.as_bytes(), f.realm, password.as_bytes()]);
    if session {
        a1 = hash::<D>(&[&a1, nonce, f.cnonce]);
    }
    let a2 = hash::<D>(&[method_uri.0, method_uri.1]);
    if f.qop.is_empty() {
        hash::<D>(&[&a1, nonce, &a2])
    } else {
        hash::<D>(&[&a1, nonce, f.nc, f.cnonce, f.qop, &a2])
    }
}

/// Each way of reading `nonce:METHOD:uri`: the method is an all-capitals field after the
/// nonce.
fn splits(head: &[u8]) -> impl Iterator<Item = (&[u8], &[u8], &[u8])> {
    head.iter()
        .enumerate()
        .filter(|(_, b)| **b == b':')
        .filter_map(move |(at, _)| {
            let nonce = head.get(..at)?;
            let rest = head.get(at + 1..)?;
            let end = rest.iter().position(|b| *b == b':')?;
            let method = rest.get(..end)?;
            let capitals =
                !method.is_empty() && method.iter().all(|b| b.is_ascii_uppercase() || *b == b'-');
            capitals.then_some((nonce, method, rest.get(end + 1..)?))
        })
}

/// What one candidate costs, and whether this capture can be checked in full.
pub(super) fn plan(realm: Option<&str>, challenge: &[u8]) -> Plan {
    let Some(f) = fields(challenge, realm) else {
        return Plan::new(1, Some(NotTried::Capture));
    };
    if f.qop.eq_ignore_ascii_case(b"auth-int") {
        return Plan::new(1, Some(NotTried::DigestBodyNotCaptured));
    }
    let n = splits(f.head).take(MAX_SPLITS + 1).count();
    Plan::new(
        u64::try_from(n.clamp(1, MAX_SPLITS)).unwrap_or(1),
        (!(1..=MAX_SPLITS).contains(&n)).then_some(NotTried::Capture),
    )
}

/// Whether `response` was computed from `password`. `algorithm` is the lower-case token of
/// the challenge (`md5`, `sha-256-sess`…).
pub(super) fn verify(
    algorithm: &str,
    user: &str,
    realm: Option<&str>,
    password: &str,
    challenge: &[u8],
    response: &[u8],
) -> bool {
    let (base, session) = match algorithm.strip_suffix("-sess") {
        Some(base) => (base, true),
        None => (algorithm, false),
    };
    let Some(f) = fields(challenge, realm) else {
        return false;
    };
    if f.qop.eq_ignore_ascii_case(b"auth-int") {
        return false;
    }
    let response = response.to_ascii_lowercase();
    splits(f.head).take(MAX_SPLITS).any(|(nonce, method, uri)| {
        let pair = (method, uri);
        let want = match base {
            "md5" => expected::<Md5>(session, user, password, &f, nonce, pair),
            "sha" => expected::<Sha1>(session, user, password, &f, nonce, pair),
            "sha-256" => expected::<Sha256>(session, user, password, &f, nonce, pair),
            "sha-512" => expected::<Sha512>(session, user, password, &f, nonce, pair),
            "sha-512-256" => expected::<Sha512_256>(session, user, password, &f, nonce, pair),
            _ => return false,
        };
        ct_eq(&want, &response)
    })
}
