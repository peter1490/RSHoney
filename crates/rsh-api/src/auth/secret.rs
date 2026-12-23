//! Bearer secrets issued by the API: API keys (`rshk_…`), node credentials (`rshn_…`) and feed
//! keys (`rshf_…`).
//!
//! A token is `<prefix>_<26-character identifier suffix>_<43-character secret>`: the identifier
//! locates the stored record, the secret (256 random bits, base64url) is checked against its
//! stored SHA-256 in constant time. The secret is shown once, at creation, and never stored.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsh_base::{Env, random_array};
use rsh_core::Sha256Digest;

/// Prefix of API-key tokens.
pub const API_KEY_PREFIX: &str = "rshk";
/// Prefix of node-credential tokens.
pub const NODE_TOKEN_PREFIX: &str = "rshn";
/// Prefix of the keys that read the list of one feed.
pub const FEED_KEY_PREFIX: &str = "rshf";
/// Prefix of the keys of lab workers.
pub const LAB_TOKEN_PREFIX: &str = "rshl";
const SUFFIX_LEN: usize = 26;
const SECRET_LEN: usize = 43;

/// A new 256-bit secret, base64url without padding.
pub fn new_secret(env: &dyn Env) -> String {
    URL_SAFE_NO_PAD.encode(random_array::<32>(env))
}

/// The token for an identifier (`key_…`, `ncr_…`) and a secret.
pub fn format_token(prefix: &str, id: &str, secret: &str) -> String {
    let suffix = id.split_once('_').map(|(_, s)| s).unwrap_or(id);
    format!("{prefix}_{suffix}_{secret}")
}

/// Splits a token into the identifier suffix and the secret.
pub fn split_token<'a>(prefix: &str, token: &'a str) -> Option<(&'a str, &'a str)> {
    let rest = token.strip_prefix(prefix)?.strip_prefix('_')?;
    if rest.len() != SUFFIX_LEN + 1 + SECRET_LEN || !rest.is_ascii() {
        return None;
    }
    let (suffix, tail) = rest.split_at(SUFFIX_LEN);
    let secret = tail.strip_prefix('_')?;
    Some((suffix, secret))
}

/// SHA-256 of a secret.
pub fn hash_secret(secret: &str) -> Sha256Digest {
    Sha256Digest::of(secret.as_bytes())
}

/// Constant-time equality of two digests.
pub fn digest_eq(a: &Sha256Digest, b: &Sha256Digest) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.0.iter().zip(b.0.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let env = rsh_base::TestEnv::default();
        let id = crate::ids::ApiKeyId::generate(&env).to_string();
        let secret = new_secret(&env);
        assert_eq!(secret.len(), SECRET_LEN);
        let token = format_token(API_KEY_PREFIX, &id, &secret);
        let (suffix, s) = split_token(API_KEY_PREFIX, &token).unwrap();
        assert_eq!(format!("key_{suffix}"), id);
        assert_eq!(s, secret);
        assert!(split_token(NODE_TOKEN_PREFIX, &token).is_none());
        assert!(split_token(API_KEY_PREFIX, "rshk_short").is_none());
        assert!(digest_eq(&hash_secret("a"), &hash_secret("a")));
        assert!(!digest_eq(&hash_secret("a"), &hash_secret("b")));
    }
}
