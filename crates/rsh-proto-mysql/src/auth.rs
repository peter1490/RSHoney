//! Server side of the password plugins: scramble verification, RSA password exchange and the
//! password-audit-tool formats of captured challenge-responses.

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::{Oaep, Pkcs1v15Encrypt, PrivateKey, PublicKey};
use rsh_base::Env;
use sha1::{Digest, Sha1};
use sha2::Sha256;

use crate::persona::KeyPair;

/// `mysql_native_password` client response:
/// `SHA1(password) XOR SHA1(scramble ‖ SHA1(SHA1(password)))`. Empty for an empty password.
pub fn native_response(password: &[u8], scramble: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let h1 = Sha1::digest(password);
    let h2 = Sha1::digest(h1);
    let mut s = Sha1::new();
    s.update(scramble);
    s.update(h2);
    let h3 = s.finalize();
    h1.iter().zip(h3.iter()).map(|(a, b)| a ^ b).collect()
}

/// `caching_sha2_password` fast-path response:
/// `SHA256(password) XOR SHA256(SHA256(SHA256(password)) ‖ scramble)`. Empty for an empty
/// password.
pub fn caching_sha2_response(password: &[u8], scramble: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return Vec::new();
    }
    let h1 = Sha256::digest(password);
    let h2 = Sha256::digest(h1);
    let mut s = Sha256::new();
    s.update(h2);
    s.update(scramble);
    let h3 = s.finalize();
    h1.iter().zip(h3.iter()).map(|(a, b)| a ^ b).collect()
}

/// Length of the `client_ed25519` nonce and signature (MariaDB `plugin/auth_ed25519`:
/// `NONCE_BYTES`, `CRYPTO_BYTES`).
pub const ED25519_NONCE_LEN: usize = 32;
/// Length of a `client_ed25519` answer.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// The `ed25519` plugin's public key for a password: the Ed25519 public key of the expanded
/// secret `SHA-512(password)` (MariaDB `crypto_sign_keypair`, which hashes the password
/// itself rather than a 32-byte seed).
pub fn ed25519_public_key(password: &[u8]) -> [u8; 32] {
    let digest: [u8; 64] = sha2::Sha512::digest(password).into();
    let esk = ed25519_dalek::hazmat::ExpandedSecretKey::from_bytes(&digest);
    ed25519_dalek::VerifyingKey::from(&esk).to_bytes()
}

/// The password hash MariaDB stores for `ed25519` (`ed25519_password()`): the public key in
/// base64 without the trailing `=`.
pub fn ed25519_password_hash(password: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(ed25519_public_key(password))
}

/// Whether `signature` is a valid `client_ed25519` answer to `nonce` for `password`.
pub fn ed25519_verify(password: &[u8], nonce: &[u8], signature: &[u8]) -> bool {
    use ed25519_dalek::Verifier as _;
    let Ok(sig) = <[u8; ED25519_SIGNATURE_LEN]>::try_from(signature) else {
        return false;
    };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&ed25519_public_key(password)) else {
        return false;
    };
    vk.verify(nonce, &ed25519_dalek::Signature::from_bytes(&sig))
        .is_ok()
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// hashcat mode 11200 (`$mysqlna$<scramble hex>*<response hex>`) for a native response.
pub fn native_crackable(scramble: &[u8], response: &[u8]) -> Option<String> {
    (response.len() == 20 && scramble.len() == 20).then(|| {
        format!(
            "$mysqlna${}*{}",
            hex::encode(scramble),
            hex::encode(response)
        )
    })
}

/// Loads and cross-checks the persona key pair.
pub fn load_key_pair(kp: &KeyPair) -> Result<(PrivateKey, PublicKey), String> {
    let private = PrivateKey::from_pkcs8_pem(&kp.private_key_pem)
        .or_else(|_| PrivateKey::from_pkcs1_pem(&kp.private_key_pem))
        .map_err(|e| format!("private key: {e}"))?;
    let public = PublicKey::from_public_key_pem(&kp.public_key_pem)
        .map_err(|e| format!("public key: {e}"))?;
    if private.to_public_key() != public {
        return Err("public key does not belong to the private key".into());
    }
    Ok((private, public))
}

/// Randomness for RSA blinding, drawn from the engine's [`Env`].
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

/// How an RSA-encrypted password was padded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RsaPadding {
    /// PKCS#1 OAEP with SHA-1.
    OaepSha1,
    /// PKCS#1 v1.5.
    Pkcs1V15,
}

/// Decrypts an RSA-encrypted password (`(password ‖ NUL) XOR scramble`) with blinding.
/// Returns the password (up to the first NUL) and the padding that worked.
///
/// OAEP (SHA-1) is tried first, then PKCS#1 v1.5. The `rsa` crate decrypts PKCS#1 v1.5 with
/// implicit rejection (invalid padding yields a synthetic message rather than an error), so a
/// decryption is only accepted when the plaintext has the protocol's structure: after the
/// XOR with the scramble it ends with the NUL terminator.
pub fn rsa_password(
    key: &PrivateKey,
    env: &dyn Env,
    scramble: &[u8],
    ciphertext: &[u8],
) -> Option<(Vec<u8>, RsaPadding)> {
    let mut rng = EnvRng(env);
    let structured = |plain: &[u8]| -> Option<Vec<u8>> {
        let x = xor(plain, scramble);
        (x.last() == Some(&0)).then(|| until_nul(&x))
    };
    if let Ok(p) = key.decrypt_blinded(&mut rng, Oaep::<Sha1>::new(), ciphertext)
        && let Some(pw) = structured(&p)
    {
        return Some((pw, RsaPadding::OaepSha1));
    }
    let p = key
        .decrypt_blinded(&mut rng, Pkcs1v15Encrypt, ciphertext)
        .ok()?;
    structured(&p).map(|pw| (pw, RsaPadding::Pkcs1V15))
}

fn xor(data: &[u8], scramble: &[u8]) -> Vec<u8> {
    if scramble.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ scramble.get(i % scramble.len()).copied().unwrap_or(0))
        .collect()
}

fn until_nul(x: &[u8]) -> Vec<u8> {
    let end = x.iter().position(|&b| b == 0).unwrap_or(x.len());
    x.get(..end).unwrap_or_default().to_vec()
}

/// `(password ‖ NUL) XOR scramble` → password (up to the first NUL).
pub fn unxor(data: &[u8], scramble: &[u8]) -> Vec<u8> {
    until_nul(&xor(data, scramble))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors computed independently with Python's hashlib (see the crate README).
    const SCRAMBLE: &[u8; 20] = b"abcdefghijklmnopqrst";

    #[test]
    fn native_known_answer() {
        let r = native_response(b"secret", SCRAMBLE);
        assert_eq!(hex::encode(&r), "8817c50fa779daef010ee7577825b0847df9842e");
        assert!(native_response(b"", SCRAMBLE).is_empty());
        assert_eq!(
            native_crackable(SCRAMBLE, &r).unwrap(),
            "$mysqlna$6162636465666768696a6b6c6d6e6f7071727374*8817c50fa779daef010ee7577825b0847df9842e"
        );
    }

    #[test]
    fn caching_sha2_known_answer() {
        let r = caching_sha2_response(b"secret", SCRAMBLE);
        assert_eq!(
            hex::encode(r),
            "c76e2898612a4cf042c77fa8c4702c4c64c0c2c557c53c4d75595aaa6abae809"
        );
    }

    #[test]
    fn unxor_round_trip() {
        let pw = b"hunter2\0";
        let x: Vec<u8> = pw
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ SCRAMBLE[i % 20])
            .collect();
        assert_eq!(unxor(&x, SCRAMBLE), b"hunter2");
        assert!(ct_eq(b"ab", b"ab"));
        assert!(!ct_eq(b"ab", b"ac"));
        assert!(!ct_eq(b"ab", b"abc"));
    }
}
