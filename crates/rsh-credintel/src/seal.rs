//! Field-level encryption of clear secrets.
//!
//! A secret is sealed with XChaCha20-Poly1305 under the provider's current encryption key.
//! The 24-byte nonce comes from `rsh_base::Env` (random nonces are safe at this size), the
//! key identifier is stored beside the ciphertext, and the associated data binds the
//! ciphertext to its record identifier and key identifier: a ciphertext copied into another
//! record does not decrypt.

use chacha20poly1305::aead::array::Array;
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::keys::{KeyError, KeyId, KeyProvider};
use crate::observation::RecordId;
use crate::secret::{SecretBytes, wipe_vec};

/// Name of the AEAD in [`SealedSecret::alg`].
pub const AEAD_ALG: &str = "xchacha20poly1305";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const AAD_LABEL: &[u8] = b"rsh-credintel/v1/sealed";

/// An encrypted secret. Holds no clear text; safe to store and log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedSecret {
    /// AEAD algorithm, [`AEAD_ALG`].
    pub alg: String,
    /// Encryption key used.
    pub key_id: KeyId,
    /// Random nonce (24 bytes), hex in JSON.
    #[serde(serialize_with = "ser_hex", deserialize_with = "de_hex")]
    pub nonce: Vec<u8>,
    /// Ciphertext followed by the 16-byte tag, hex in JSON.
    #[serde(serialize_with = "ser_hex", deserialize_with = "de_hex")]
    pub ciphertext: Vec<u8>,
}

fn ser_hex<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&hex::encode(v))
}

fn de_hex<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let s = String::deserialize(d)?;
    hex::decode(s).map_err(serde::de::Error::custom)
}

/// Failure to seal or open a secret. Carries no secret material.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The key could not be obtained.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// Unknown algorithm or malformed nonce.
    #[error("unsupported or malformed sealed secret")]
    Malformed,
    /// Authentication failed: wrong key, wrong record, or tampered ciphertext.
    #[error("sealed secret failed authentication")]
    Authentication,
    /// Encryption failed (message too long for the AEAD).
    #[error("encryption failed")]
    Encryption,
}

/// The clear material behind a sealed secret.
pub(crate) enum SecretMaterial {
    /// A password (clear text, possibly not UTF-8).
    Password(SecretBytes),
    /// A challenge–response exchange.
    ChallengeResponse {
        scheme: String,
        challenge: Vec<u8>,
        response: Vec<u8>,
        crackable: Option<SecretBytes>,
    },
    /// A password hash sent as such.
    Hash { scheme: String, value: SecretBytes },
}

const TAG_PASSWORD: u8 = 1;
const TAG_CR: u8 = 2;
const TAG_HASH: u8 = 3;
const FORMAT_VERSION: u8 = 1;

impl SecretMaterial {
    /// Length-prefixed binary encoding, in a buffer that is zeroised on drop.
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        fn put(buf: &mut Vec<u8>, field: &[u8]) {
            let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
            buf.extend_from_slice(&len.to_be_bytes());
            let take = usize::try_from(len).unwrap_or(0).min(field.len());
            buf.extend_from_slice(&field[..take]);
        }
        let cap = match self {
            Self::Password(p) => p.len().saturating_add(8),
            Self::ChallengeResponse {
                scheme,
                challenge,
                response,
                crackable,
            } => scheme
                .len()
                .saturating_add(challenge.len())
                .saturating_add(response.len())
                .saturating_add(crackable.as_ref().map_or(0, SecretBytes::len))
                .saturating_add(24),
            Self::Hash { scheme, value } => {
                scheme.len().saturating_add(value.len()).saturating_add(16)
            }
        };
        // Reserve once so the buffer never reallocates (a reallocation would leave an
        // un-zeroised copy behind).
        let mut buf = Zeroizing::new(Vec::with_capacity(cap.saturating_add(2)));
        buf.push(FORMAT_VERSION);
        match self {
            Self::Password(p) => {
                buf.push(TAG_PASSWORD);
                put(&mut buf, p.expose());
            }
            Self::ChallengeResponse {
                scheme,
                challenge,
                response,
                crackable,
            } => {
                buf.push(TAG_CR);
                put(&mut buf, scheme.as_bytes());
                put(&mut buf, challenge);
                put(&mut buf, response);
                match crackable {
                    Some(c) => {
                        buf.push(1);
                        put(&mut buf, c.expose());
                    }
                    None => buf.push(0),
                }
            }
            Self::Hash { scheme, value } => {
                buf.push(TAG_HASH);
                put(&mut buf, scheme.as_bytes());
                put(&mut buf, value.expose());
            }
        }
        buf
    }

    /// Decodes [`Self::encode`] output. Returns `None` on any inconsistency.
    fn decode(bytes: &[u8]) -> Option<Self> {
        struct Reader<'a> {
            b: &'a [u8],
        }
        impl<'a> Reader<'a> {
            fn byte(&mut self) -> Option<u8> {
                let (first, rest) = self.b.split_first()?;
                self.b = rest;
                Some(*first)
            }
            fn field(&mut self) -> Option<&'a [u8]> {
                let len_bytes = self.b.get(..4)?;
                let len = usize::try_from(u32::from_be_bytes(len_bytes.try_into().ok()?)).ok()?;
                let end = 4usize.checked_add(len)?;
                let field = self.b.get(4..end)?;
                self.b = self.b.get(end..)?;
                Some(field)
            }
        }
        let mut r = Reader { b: bytes };
        if r.byte()? != FORMAT_VERSION {
            return None;
        }
        let out = match r.byte()? {
            TAG_PASSWORD => Self::Password(SecretBytes::copy_from(r.field()?)),
            TAG_CR => {
                let scheme = String::from_utf8_lossy(r.field()?).into_owned();
                let challenge = r.field()?.to_vec();
                let response = r.field()?.to_vec();
                let crackable = match r.byte()? {
                    0 => None,
                    1 => Some(SecretBytes::copy_from(r.field()?)),
                    _ => return None,
                };
                Self::ChallengeResponse {
                    scheme,
                    challenge,
                    response,
                    crackable,
                }
            }
            TAG_HASH => {
                let scheme = String::from_utf8_lossy(r.field()?).into_owned();
                let value = SecretBytes::copy_from(r.field()?);
                Self::Hash { scheme, value }
            }
            _ => return None,
        };
        if !r.b.is_empty() {
            return None;
        }
        Some(out)
    }
}

fn aad(record_id: &RecordId, key_id: &KeyId) -> Vec<u8> {
    let mut a = Vec::with_capacity(
        AAD_LABEL
            .len()
            .saturating_add(record_id.as_str().len())
            .saturating_add(key_id.as_str().len())
            .saturating_add(2),
    );
    a.extend_from_slice(AAD_LABEL);
    a.push(0);
    a.extend_from_slice(record_id.as_str().as_bytes());
    a.push(0);
    a.extend_from_slice(key_id.as_str().as_bytes());
    a
}

/// Seals `material` for `record_id` under the current encryption key.
pub(crate) fn seal(
    keys: &dyn KeyProvider,
    env: &dyn rsh_base::Env,
    record_id: &RecordId,
    material: &SecretMaterial,
) -> Result<SealedSecret, CryptoError> {
    let key_id = keys.current_encryption_key_id()?;
    let key = keys.encryption_key(&key_id)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.expose()).map_err(|_| CryptoError::Malformed)?;
    let nonce_bytes = rsh_base::random_array::<NONCE_LEN>(env);
    let nonce = Array::from(nonce_bytes);
    let plain = material.encode();
    let mut buf = Vec::with_capacity(plain.len().saturating_add(TAG_LEN));
    buf.extend_from_slice(&plain);
    let tag = match cipher.encrypt_inout_detached(
        &nonce,
        &aad(record_id, &key_id),
        buf.as_mut_slice().into(),
    ) {
        Ok(tag) => tag,
        Err(_) => {
            // The buffer still holds clear text.
            wipe_vec(&mut buf);
            return Err(CryptoError::Encryption);
        }
    };
    buf.extend_from_slice(&tag);
    Ok(SealedSecret {
        alg: AEAD_ALG.to_owned(),
        key_id,
        nonce: nonce_bytes.to_vec(),
        ciphertext: buf,
    })
}

/// Opens a sealed secret of `record_id`.
pub(crate) fn open(
    keys: &dyn KeyProvider,
    record_id: &RecordId,
    sealed: &SealedSecret,
) -> Result<SecretMaterial, CryptoError> {
    if sealed.alg != AEAD_ALG {
        return Err(CryptoError::Malformed);
    }
    let nonce_bytes: [u8; NONCE_LEN] = sealed
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::Malformed)?;
    let split = sealed
        .ciphertext
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(CryptoError::Authentication)?;
    let (body, tag_bytes) = sealed.ciphertext.split_at(split);
    let tag_arr: [u8; TAG_LEN] = tag_bytes
        .try_into()
        .map_err(|_| CryptoError::Authentication)?;
    let key = keys.encryption_key(&sealed.key_id)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.expose()).map_err(|_| CryptoError::Malformed)?;
    let mut buf = Zeroizing::new(body.to_vec());
    cipher
        .decrypt_inout_detached(
            &Array::from(nonce_bytes),
            &aad(record_id, &sealed.key_id),
            buf.as_mut_slice().into(),
            &Array::from(tag_arr),
        )
        .map_err(|_| CryptoError::Authentication)?;
    SecretMaterial::decode(&buf).ok_or(CryptoError::Malformed)
}

/// Re-seals a secret under the provider's current encryption key, for key rotation.
///
/// Returns `Ok(None)` when the secret is already sealed under the current key. The clear
/// material exists only inside this call and is zeroised before it returns.
pub fn reencrypt(
    keys: &dyn KeyProvider,
    env: &dyn rsh_base::Env,
    record_id: &RecordId,
    sealed: &SealedSecret,
) -> Result<Option<SealedSecret>, CryptoError> {
    let current = keys.current_encryption_key_id()?;
    if current == sealed.key_id {
        return Ok(None);
    }
    let material = open(keys, record_id, sealed)?;
    seal(keys, env, record_id, &material).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::InMemoryKeyProvider;

    fn rid(s: &str) -> RecordId {
        RecordId::from_string(s.to_owned())
    }

    #[test]
    fn round_trip_and_binding() {
        let env = rsh_base::TestEnv::default();
        let keys = InMemoryKeyProvider::generate(&env);
        let m = SecretMaterial::Password(SecretBytes::copy_from(b"Summer2026!"));
        let sealed = seal(&keys, &env, &rid("cred_a"), &m).expect("seal");
        match open(&keys, &rid("cred_a"), &sealed).expect("open") {
            SecretMaterial::Password(p) => assert_eq!(p.expose(), b"Summer2026!"),
            _ => panic!("wrong variant"),
        }
        // Bound to the record id.
        assert_eq!(
            open(&keys, &rid("cred_b"), &sealed).err(),
            Some(CryptoError::Authentication)
        );
    }

    #[test]
    fn material_codec_round_trips_and_rejects_garbage() {
        let m = SecretMaterial::ChallengeResponse {
            scheme: "ntlmv2".into(),
            challenge: vec![1, 2, 3],
            response: vec![4, 5],
            crackable: Some(SecretBytes::copy_from(b"u::d:1122:aa:bb")),
        };
        let enc = m.encode();
        match SecretMaterial::decode(&enc) {
            Some(SecretMaterial::ChallengeResponse {
                scheme, crackable, ..
            }) => {
                assert_eq!(scheme, "ntlmv2");
                assert_eq!(
                    crackable.map(|c| c.expose().to_vec()),
                    Some(b"u::d:1122:aa:bb".to_vec())
                );
            }
            _ => panic!("decode failed"),
        }
        assert!(SecretMaterial::decode(&[]).is_none());
        assert!(SecretMaterial::decode(&[1, 1, 0xff, 0xff, 0xff, 0xff]).is_none());
        let mut trailing = enc.to_vec();
        trailing.push(0);
        assert!(SecretMaterial::decode(&trailing).is_none());
    }
}
