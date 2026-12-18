//! The decoy's own RSA key pair for the MySQL password exchange without TLS
//! (`caching_sha2_password` full authentication, `sha256_password`).
//!
//! **Key material is per decoy.** An engine persona that carries a key pair says that the
//! product has one (MySQL 8 generates its own at first start); the key in the document is a
//! lab key, checked into a repository, and is never served. The decoy gets a key pair of
//! the same size, generated on first use and kept under the node's state directory
//! (`catalog.persistent`, kind [`KEPT_KIND`]), so it stays the same across rebuilds and
//! restarts, like a real installation's. A persona without a key pair stays without one
//! (the product's answer to a public-key request then applies).

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::traits::PublicKeyParts;
use rsh_base::Env;
use rsh_proto_mysql::KeyPair;

use crate::services::DecoyContext;

/// Kept-item kind of the decoys' RSA private keys.
pub const KEPT_KIND: &str = "mysql-rsa-key";
/// Smallest and largest key sizes generated (bits).
pub const MIN_BITS: usize = 1024;
/// Largest key size generated (bits).
pub const MAX_BITS: usize = 4096;

/// Randomness for key generation, from the node's [`Env`].
struct EnvRng<'a>(&'a dyn Env);

impl TryRng for EnvRng<'_> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.0.fill_random(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.0.fill_random(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_random(dst);
        Ok(())
    }
}

impl TryCryptoRng for EnvRng<'_> {}

/// Size in bits of the persona's key (the product's key size), within the bounds.
pub fn key_bits(persona_key: &KeyPair) -> usize {
    let pem = &persona_key.private_key_pem;
    let bits = rsa::PrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| rsa::PrivateKey::from_pkcs1_pem(pem))
        .ok()
        .map_or(2048, |k| k.size().saturating_mul(8));
    bits.clamp(MIN_BITS, MAX_BITS)
}

/// A fresh key pair of `bits`, as PEM (PKCS#8 private key, SubjectPublicKeyInfo public key
/// with 64-character lines, as MySQL sends it).
pub fn generate(bits: usize, env: &dyn Env) -> Result<KeyPair, String> {
    let key = rsa::PrivateKey::new(&mut EnvRng(env), bits).map_err(|e| e.to_string())?;
    pair_of(&key)
}

fn pair_of(key: &rsa::PrivateKey) -> Result<KeyPair, String> {
    let private = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| e.to_string())?;
    let public = key
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| e.to_string())?;
    Ok(KeyPair {
        private_key_pem: private.as_str().to_owned(),
        public_key_pem: public,
    })
}

/// The decoy's key pair for a persona whose key pair is `persona_key`: generated once per
/// decoy and kept.
pub fn decoy_key_pair(ctx: &DecoyContext<'_>, persona_key: &KeyPair) -> Result<KeyPair, String> {
    let bits = key_bits(persona_key);
    let env = ctx.shared.env.clone();
    let mut failure = None;
    let kept = ctx
        .catalog
        .persistent(
            KEPT_KIND,
            &format!("{}-{bits}", ctx.decoy.id),
            &mut || match generate(bits, env.as_ref()) {
                Ok(kp) => kp.private_key_pem.into_bytes(),
                Err(e) => {
                    failure = Some(e);
                    Vec::new()
                }
            },
        )
        .map_err(|e| format!("decoy RSA key: {e}"))?;
    if let Some(e) = failure {
        return Err(format!("decoy RSA key: {e}"));
    }
    let pem = String::from_utf8(kept).map_err(|_| "decoy RSA key: not PEM".to_owned())?;
    let key = rsa::PrivateKey::from_pkcs8_pem(&pem).map_err(|e| {
        format!(
            "decoy RSA key: kept item {KEPT_KIND}/{}-{bits} unreadable ({e}); \
             remove it to generate a new key",
            ctx.decoy.id
        )
    })?;
    pair_of(&key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_pairs_load_in_the_engine_and_differ() {
        let env = rsh_base::SystemEnv::new();
        let a = generate(1024, &env).unwrap_or_else(|e| panic!("{e}"));
        let b = generate(1024, &env).unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(a.public_key_pem, b.public_key_pem);
        assert!(a.public_key_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(a.public_key_pem.ends_with("-----END PUBLIC KEY-----\n"));
        assert!(rsh_proto_mysql::auth::load_key_pair(&a).is_ok());
        assert_eq!(key_bits(&a), 1024);
    }
}
