//! Platform secrets: master keys, key ids, rotation and sub-key derivation.
//!
//! A token never carries its key id in clear (that would be a constant an attacker could
//! fingerprint). Verification tries every key of the [`Keyring`]; a keyring is therefore
//! small ([`MAX_KEYS`]) and the key that verified is reported with the trip.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use rsh_base::Env;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{HoneytokenError, Result};

/// HMAC-SHA-256 with a fixed key.
pub(crate) type HmacSha256 = Hmac<Sha256>;

/// Maximum number of keys in a keyring (each one costs a verification attempt per candidate).
pub const MAX_KEYS: usize = 16;

/// Length of a master secret, in bytes.
pub const SECRET_LEN: usize = 32;

/// Identifier of a master key. Never encoded in tokens; reported after verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(pub u16);

/// Lifecycle state of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    /// May mint new placements (from `not_before`), re-mint and verify.
    Active,
    /// May re-mint existing placements and verify; never chosen for new placements.
    VerifyOnly,
    /// Compromised or withdrawn: never mints. Tokens still verify, but trips are flagged,
    /// because whoever holds a revoked key can forge tokens under it.
    Revoked,
}

/// One master key with its lifecycle metadata. Serialises the secret as hex: store it
/// encrypted at rest (control plane, see plan 02 §9).
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyEntry {
    /// Identifier, unique within a keyring.
    pub id: KeyId,
    /// The 32-byte master secret.
    #[serde(with = "secret_hex")]
    secret: Zeroizing<[u8; SECRET_LEN]>,
    /// Lifecycle state.
    pub state: KeyState,
    /// Unix seconds from which the key may mint new placements.
    #[serde(default)]
    pub not_before: u64,
    /// Unix seconds after which the key no longer mints (re-minting included). Tokens
    /// keep verifying; trips are flagged as `expired_key`.
    #[serde(default)]
    pub mint_until: Option<u64>,
}

impl fmt::Debug for KeyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyEntry")
            .field("id", &self.id)
            .field("secret", &"<redacted>")
            .field("state", &self.state)
            .field("not_before", &self.not_before)
            .field("mint_until", &self.mint_until)
            .finish()
    }
}

impl KeyEntry {
    /// Builds an entry from existing secret bytes (exactly [`SECRET_LEN`]).
    pub fn from_secret(id: KeyId, secret: &[u8], state: KeyState, not_before: u64) -> Result<Self> {
        let arr: [u8; SECRET_LEN] = secret.try_into().map_err(|_| {
            HoneytokenError::Key(format!(
                "secret must be {SECRET_LEN} bytes, got {}",
                secret.len()
            ))
        })?;
        Ok(Self {
            id,
            secret: Zeroizing::new(arr),
            state,
            not_before,
            mint_until: None,
        })
    }

    /// Generates a fresh active key from `env`'s randomness, valid from `env`'s now.
    pub fn generate(id: KeyId, env: &dyn Env) -> Self {
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        env.fill_random(secret.as_mut());
        Self {
            id,
            secret,
            state: KeyState::Active,
            not_before: rsh_base::unix_seconds(env),
            mint_until: None,
        }
    }

    fn may_mint_at(&self, now: u64) -> bool {
        self.state != KeyState::Revoked && self.mint_until.is_none_or(|until| now < until)
    }
}

/// Derived per-purpose MAC states of one master key.
#[derive(Clone)]
pub(crate) struct DerivedKeys {
    pub(crate) id: KeyId,
    pub(crate) state: KeyState,
    pub(crate) mint_until: Option<u64>,
    /// Keyed permutation round function.
    pub(crate) prp: HmacSha256,
    /// Envelope authentication tag.
    pub(crate) tag: HmacSha256,
    /// Discriminator label hashing.
    pub(crate) disc: HmacSha256,
    /// Deterministic filler (non-carrier fields of composite tokens).
    pub(crate) filler: HmacSha256,
    /// Decoy signing keys (JWT secrets…).
    pub(crate) sign: HmacSha256,
}

impl DerivedKeys {
    fn derive(entry: &KeyEntry) -> Result<Self> {
        let sub = |purpose: &str| -> Result<HmacSha256> {
            let mut m = new_mac(entry.secret.as_ref())?;
            m.update(b"rsh-honeytoken/v1/");
            m.update(purpose.as_bytes());
            let mut sub_key = Zeroizing::new([0u8; 32]);
            sub_key.copy_from_slice(m.finalize().into_bytes().as_slice());
            new_mac(sub_key.as_ref())
        };
        Ok(Self {
            id: entry.id,
            state: entry.state,
            mint_until: entry.mint_until,
            prp: sub("prp")?,
            tag: sub("tag")?,
            disc: sub("disc")?,
            filler: sub("filler")?,
            sign: sub("sign")?,
        })
    }
}

pub(crate) fn new_mac(key: &[u8]) -> Result<HmacSha256> {
    <HmacSha256 as KeyInit>::new_from_slice(key)
        .map_err(|_| HoneytokenError::Internal("HMAC rejected key length".into()))
}

/// Feeds length-prefixed fields into a MAC so that field boundaries are unambiguous.
pub(crate) fn update_fields(mac: &mut HmacSha256, fields: &[&[u8]]) {
    for f in fields {
        let len = u32::try_from(f.len()).unwrap_or(u32::MAX);
        mac.update(&len.to_be_bytes());
        mac.update(f);
    }
}

/// Expands a keyed MAC state into `len` pseudo-random bytes (HMAC in counter mode).
pub(crate) fn expand(base: &HmacSha256, fields: &[&[u8]], len: usize) -> Vec<u8> {
    let mut prefix = base.clone();
    update_fields(&mut prefix, fields);
    let mut out = Vec::with_capacity(len.saturating_add(32));
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut m = prefix.clone();
        m.update(&counter.to_be_bytes());
        out.extend_from_slice(m.finalize().into_bytes().as_slice());
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// A set of master keys: one chosen for new placements, all usable for verification.
#[derive(Clone)]
pub struct Keyring {
    entries: Vec<KeyEntry>,
    derived: Vec<DerivedKeys>,
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.entries.iter()).finish()
    }
}

impl Keyring {
    /// Builds a keyring. Ids must be unique; at most [`MAX_KEYS`] entries.
    pub fn new(entries: Vec<KeyEntry>) -> Result<Self> {
        if entries.is_empty() {
            return Err(HoneytokenError::Key("keyring is empty".into()));
        }
        if entries.len() > MAX_KEYS {
            return Err(HoneytokenError::Key(format!(
                "at most {MAX_KEYS} keys, got {}",
                entries.len()
            )));
        }
        for (i, a) in entries.iter().enumerate() {
            if entries.iter().skip(i + 1).any(|b| b.id == a.id) {
                return Err(HoneytokenError::Key(format!("duplicate key id {:?}", a.id)));
            }
        }
        let derived = entries
            .iter()
            .map(DerivedKeys::derive)
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { entries, derived })
    }

    /// The entries, in insertion order.
    pub fn entries(&self) -> &[KeyEntry] {
        &self.entries
    }

    /// Returns a new keyring with `entry` added (rotation step 1: introduce the new key).
    pub fn with_added(&self, entry: KeyEntry) -> Result<Self> {
        let mut entries = self.entries.clone();
        entries.push(entry);
        Self::new(entries)
    }

    /// Returns a new keyring where key `id` has `state` (rotation step 2: demote the old key
    /// to [`KeyState::VerifyOnly`], or revoke it).
    pub fn with_state(&self, id: KeyId, state: KeyState) -> Result<Self> {
        let mut entries = self.entries.clone();
        let entry = entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(HoneytokenError::KeyUnavailable(id))?;
        entry.state = state;
        Self::new(entries)
    }

    /// Returns a new keyring without key `id` (rotation step 3: tokens under it stop verifying).
    pub fn without(&self, id: KeyId) -> Result<Self> {
        let entries: Vec<KeyEntry> = self
            .entries
            .iter()
            .filter(|e| e.id != id)
            .cloned()
            .collect();
        Self::new(entries)
    }

    /// The key new placements are pinned to at `now`: the active key with the latest
    /// `not_before` that has started and may still mint (highest id on ties).
    pub fn active_for_new(&self, now: u64) -> Option<KeyId> {
        self.entries
            .iter()
            .filter(|e| e.state == KeyState::Active && e.not_before <= now && e.may_mint_at(now))
            .max_by_key(|e| (e.not_before, e.id))
            .map(|e| e.id)
    }

    pub(crate) fn for_minting(&self, id: KeyId, now: u64) -> Option<&DerivedKeys> {
        let entry = self.entries.iter().find(|e| e.id == id)?;
        if !entry.may_mint_at(now) {
            return None;
        }
        self.derived.iter().find(|d| d.id == id)
    }

    pub(crate) fn derived(&self) -> &[DerivedKeys] {
        &self.derived
    }

    pub(crate) fn derived_by_id(&self, id: KeyId) -> Option<&DerivedKeys> {
        self.derived.iter().find(|d| d.id == id)
    }
}

mod secret_hex {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    use super::SECRET_LEN;

    pub(super) fn serialize<S: Serializer>(
        v: &Zeroizing<[u8; SECRET_LEN]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let hex = Zeroizing::new(hex::encode(v.as_ref()));
        s.serialize_str(&hex)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, D::Error> {
        let s = Zeroizing::new(String::deserialize(d)?);
        let mut out = Zeroizing::new([0u8; SECRET_LEN]);
        hex::decode_to_slice(s.as_bytes(), out.as_mut()).map_err(serde::de::Error::custom)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secret() {
        let k = KeyEntry::from_secret(KeyId(1), &[7u8; 32], KeyState::Active, 0).unwrap();
        let s = format!("{k:?}");
        assert!(s.contains("redacted"));
        assert!(!s.contains("07"));
    }

    #[test]
    fn serde_round_trip() {
        let k = KeyEntry::from_secret(KeyId(3), &[0xAB; 32], KeyState::VerifyOnly, 10).unwrap();
        let json = serde_json::to_string(&k).unwrap();
        let back: KeyEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back.id, KeyId(3));
        assert_eq!(back.secret.as_ref(), &[0xAB; 32]);
        assert_eq!(back.state, KeyState::VerifyOnly);
    }

    #[test]
    fn active_selection_prefers_latest_started() {
        let a = KeyEntry::from_secret(KeyId(1), &[1; 32], KeyState::Active, 100).unwrap();
        let b = KeyEntry::from_secret(KeyId(2), &[2; 32], KeyState::Active, 200).unwrap();
        let ring = Keyring::new(vec![a, b]).unwrap();
        assert_eq!(ring.active_for_new(150), Some(KeyId(1)));
        assert_eq!(ring.active_for_new(250), Some(KeyId(2)));
        assert_eq!(ring.active_for_new(50), None);
        let ring = ring.with_state(KeyId(2), KeyState::VerifyOnly).unwrap();
        assert_eq!(ring.active_for_new(250), Some(KeyId(1)));
    }

    #[test]
    fn rejects_duplicates_and_bad_lengths() {
        let a = KeyEntry::from_secret(KeyId(1), &[1; 32], KeyState::Active, 0).unwrap();
        assert!(Keyring::new(vec![a.clone(), a]).is_err());
        assert!(KeyEntry::from_secret(KeyId(1), &[1; 31], KeyState::Active, 0).is_err());
        assert!(Keyring::new(vec![]).is_err());
    }
}
