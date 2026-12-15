//! JSON Web Token parsing and signature verification (RFC 7515, 7517, 7518, 7519).
//!
//! Strict by construction: compact serialisation only, bounded sizes, no `none`, no symmetric
//! algorithms, no `crit`, no key material taken from the token (`jwk`, `jku`, `x5u` are never
//! followed), the key must carry the token's `kid`, its type must match the algorithm, and an
//! algorithm the key declares must equal the token's. Signatures are checked with `ring`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature;
use serde_json::{Map, Value};

use crate::macros::api_enum;

api_enum! {
    /// Asymmetric JWS algorithms accepted for access tokens.
    pub enum JwsAlg {
        /// RSASSA-PKCS1-v1_5 with SHA-256.
        Rs256 => "RS256",
        /// RSASSA-PKCS1-v1_5 with SHA-384.
        Rs384 => "RS384",
        /// RSASSA-PKCS1-v1_5 with SHA-512.
        Rs512 => "RS512",
        /// RSASSA-PSS with SHA-256.
        Ps256 => "PS256",
        /// RSASSA-PSS with SHA-384.
        Ps384 => "PS384",
        /// RSASSA-PSS with SHA-512.
        Ps512 => "PS512",
        /// ECDSA P-256 with SHA-256.
        Es256 => "ES256",
        /// ECDSA P-384 with SHA-384.
        Es384 => "ES384",
        /// Ed25519.
        EdDsa => "EdDSA",
    }
}

/// Why a token or key set was refused. Never shown to clients beyond the code.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    /// Not a compact JWS.
    #[error("malformed token")]
    Malformed,
    /// Too large.
    #[error("token too large")]
    TooLarge,
    /// The algorithm is not accepted.
    #[error("algorithm not accepted")]
    Algorithm,
    /// The header has no `kid`.
    #[error("missing key id")]
    MissingKid,
    /// The header carries unsupported critical extensions.
    #[error("unsupported critical header")]
    Critical,
    /// The key does not suit the algorithm.
    #[error("key does not match algorithm")]
    KeyMismatch,
    /// The signature does not verify.
    #[error("bad signature")]
    BadSignature,
    /// The key set is malformed.
    #[error("malformed key set")]
    KeySet,
}

/// Public key material of a JWK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyMaterial {
    /// RSA modulus and exponent, big-endian without leading zeros.
    Rsa {
        /// Modulus.
        n: Vec<u8>,
        /// Exponent.
        e: Vec<u8>,
    },
    /// EC P-256 public point, uncompressed (`04 || x || y`).
    P256(Vec<u8>),
    /// EC P-384 public point, uncompressed.
    P384(Vec<u8>),
    /// Ed25519 public key.
    Ed25519(Vec<u8>),
}

/// One verification key from a key set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Jwk {
    /// Key id.
    pub kid: String,
    /// Algorithm the key is restricted to, if declared.
    pub alg: Option<JwsAlg>,
    /// Material.
    pub material: KeyMaterial,
}

/// Largest number of keys kept from one key set.
pub const MAX_KEYS: usize = 64;

fn b64(v: Option<&Value>) -> Option<Vec<u8>> {
    let s = v?.as_str()?;
    if s.len() > 2048 {
        return None;
    }
    URL_SAFE_NO_PAD.decode(s).ok()
}

fn strip_zeros(mut v: Vec<u8>) -> Vec<u8> {
    let n = v.iter().take_while(|b| **b == 0).count();
    v.drain(..n);
    v
}

/// Parses a JWK Set document. Keys that are not signature keys, or of an unsupported type, are
/// skipped; keys without `kid` are skipped (a token must name its key).
pub fn parse_jwks(bytes: &[u8]) -> Result<Vec<Jwk>, JwtError> {
    let doc: Value = serde_json::from_slice(bytes).map_err(|_| JwtError::KeySet)?;
    let keys = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(JwtError::KeySet)?;
    let mut out = Vec::new();
    for k in keys.iter().take(256) {
        let Some(obj) = k.as_object() else { continue };
        if let Some(u) = obj.get("use")
            && u.as_str() != Some("sig")
        {
            continue;
        }
        let Some(kid) = obj.get("kid").and_then(Value::as_str) else {
            continue;
        };
        if kid.is_empty() || kid.len() > 256 {
            continue;
        }
        let alg = match obj.get("alg").and_then(Value::as_str) {
            None => None,
            Some(a) => match a.parse::<JwsAlg>() {
                Ok(a) => Some(a),
                Err(_) => continue,
            },
        };
        let material = match obj.get("kty").and_then(Value::as_str) {
            Some("RSA") => match (b64(obj.get("n")), b64(obj.get("e"))) {
                (Some(n), Some(e)) => KeyMaterial::Rsa {
                    n: strip_zeros(n),
                    e: strip_zeros(e),
                },
                _ => continue,
            },
            Some("EC") => {
                let (Some(x), Some(y)) = (b64(obj.get("x")), b64(obj.get("y"))) else {
                    continue;
                };
                let crv = obj.get("crv").and_then(Value::as_str);
                let size = match crv {
                    Some("P-256") => 32,
                    Some("P-384") => 48,
                    _ => continue,
                };
                if x.len() != size || y.len() != size {
                    continue;
                }
                let mut point = Vec::with_capacity(1 + 2 * size);
                point.push(4);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                if size == 32 {
                    KeyMaterial::P256(point)
                } else {
                    KeyMaterial::P384(point)
                }
            }
            Some("OKP") => {
                if obj.get("crv").and_then(Value::as_str) != Some("Ed25519") {
                    continue;
                }
                match b64(obj.get("x")) {
                    Some(x) if x.len() == 32 => KeyMaterial::Ed25519(x),
                    _ => continue,
                }
            }
            _ => continue,
        };
        out.push(Jwk {
            kid: kid.to_owned(),
            alg,
            material,
        });
        if out.len() >= MAX_KEYS {
            break;
        }
    }
    Ok(out)
}

/// A token whose structure is valid and whose signature is not yet checked.
#[derive(Clone, Debug)]
pub struct Unverified<'a> {
    /// Algorithm.
    pub alg: JwsAlg,
    /// Key id.
    pub kid: String,
    /// `header.payload`, the signed bytes.
    pub signing_input: &'a str,
    /// Decoded signature.
    pub signature: Vec<u8>,
    /// Decoded claims object.
    pub claims: Map<String, Value>,
}

/// Size limits for tokens.
pub const MAX_TOKEN_BYTES: usize = 16 * 1024;

fn decode_part(part: &str) -> Result<Vec<u8>, JwtError> {
    if part.is_empty() || part.contains('=') {
        return Err(JwtError::Malformed);
    }
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| JwtError::Malformed)
}

/// Splits and decodes a compact JWS, checking the header against `accepted` algorithms.
pub fn decode<'a>(token: &'a str, accepted: &[JwsAlg]) -> Result<Unverified<'a>, JwtError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(JwtError::TooLarge);
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::Malformed);
    };
    let header: Value =
        serde_json::from_slice(&decode_part(h)?).map_err(|_| JwtError::Malformed)?;
    let header = header.as_object().ok_or(JwtError::Malformed)?;
    if header.contains_key("crit") {
        return Err(JwtError::Critical);
    }
    if let Some(t) = header.get("typ") {
        let t = t.as_str().ok_or(JwtError::Malformed)?.to_ascii_lowercase();
        if t != "jwt" && t != "at+jwt" && t != "application/at+jwt" {
            return Err(JwtError::Malformed);
        }
    }
    let alg: JwsAlg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(JwtError::Malformed)?
        .parse()
        .map_err(|_| JwtError::Algorithm)?;
    if !accepted.contains(&alg) {
        return Err(JwtError::Algorithm);
    }
    let kid = header
        .get("kid")
        .and_then(Value::as_str)
        .filter(|k| !k.is_empty() && k.len() <= 256)
        .ok_or(JwtError::MissingKid)?
        .to_owned();
    let claims: Value =
        serde_json::from_slice(&decode_part(p)?).map_err(|_| JwtError::Malformed)?;
    let Value::Object(claims) = claims else {
        return Err(JwtError::Malformed);
    };
    let signature = decode_part(s)?;
    if signature.len() > 1024 {
        return Err(JwtError::Malformed);
    }
    let signing_input = &token[..h.len() + 1 + p.len()];
    Ok(Unverified {
        alg,
        kid,
        signing_input,
        signature,
        claims,
    })
}

/// Verifies the signature of `token` with `key`.
pub fn verify(token: &Unverified<'_>, key: &Jwk) -> Result<(), JwtError> {
    if key.alg.is_some_and(|a| a != token.alg) {
        return Err(JwtError::KeyMismatch);
    }
    let msg = token.signing_input.as_bytes();
    let sig = token.signature.as_slice();
    let ok = match (&key.material, token.alg) {
        (KeyMaterial::Rsa { n, e }, alg) => {
            let params: &signature::RsaParameters = match alg {
                JwsAlg::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                JwsAlg::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                JwsAlg::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                JwsAlg::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
                JwsAlg::Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
                JwsAlg::Ps512 => &signature::RSA_PSS_2048_8192_SHA512,
                _ => return Err(JwtError::KeyMismatch),
            };
            signature::RsaPublicKeyComponents { n, e }
                .verify(params, msg, sig)
                .is_ok()
        }
        (KeyMaterial::P256(point), JwsAlg::Es256) => {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(msg, sig)
                .is_ok()
        }
        (KeyMaterial::P384(point), JwsAlg::Es384) => {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point)
                .verify(msg, sig)
                .is_ok()
        }
        (KeyMaterial::Ed25519(x), JwsAlg::EdDsa) => {
            signature::UnparsedPublicKey::new(&signature::ED25519, x)
                .verify(msg, sig)
                .is_ok()
        }
        _ => return Err(JwtError::KeyMismatch),
    };
    if ok {
        Ok(())
    } else {
        Err(JwtError::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_structural_problems() {
        let all = JwsAlg::ALL;
        assert_eq!(decode("a.b", all).unwrap_err(), JwtError::Malformed);
        assert_eq!(decode("a.b.c.d", all).unwrap_err(), JwtError::Malformed);
        let none = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(b"{}")
        );
        assert_eq!(decode(&none, all).unwrap_err(), JwtError::Algorithm);
        let hs = format!(
            "{}.{}.c2ln",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","kid":"k"}"#),
            URL_SAFE_NO_PAD.encode(b"{}")
        );
        assert_eq!(decode(&hs, all).unwrap_err(), JwtError::Algorithm);
        let nokid = format!(
            "{}.{}.c2ln",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#),
            URL_SAFE_NO_PAD.encode(b"{}")
        );
        assert_eq!(decode(&nokid, all).unwrap_err(), JwtError::MissingKid);
        let crit = format!(
            "{}.{}.c2ln",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"k","crit":["b64"]}"#),
            URL_SAFE_NO_PAD.encode(b"{}")
        );
        assert_eq!(decode(&crit, all).unwrap_err(), JwtError::Critical);
        assert_eq!(
            decode(&"a".repeat(MAX_TOKEN_BYTES + 1), all).unwrap_err(),
            JwtError::TooLarge
        );
    }

    #[test]
    fn jwks_skips_unusable_keys() {
        let doc = br#"{"keys":[
            {"kty":"oct","kid":"s","k":"AAAA"},
            {"kty":"RSA","kid":"enc","use":"enc","n":"AQAB","e":"AQAB"},
            {"kty":"RSA","n":"AQAB","e":"AQAB"},
            {"kty":"OKP","crv":"Ed25519","kid":"ed","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
        ]}"#;
        let keys = parse_jwks(doc).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kid, "ed");
        assert!(parse_jwks(b"[]").is_err());
    }
}
