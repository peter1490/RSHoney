//! Observations (what comes in) and credential records (what is kept).
//!
//! An [`Observation`] holds a clear secret: it redacts it in `Debug` and zeroises it on drop.
//! A [`CredentialRecord`] holds no clear secret at all: only a keyed hash, shape features and
//! an AEAD ciphertext. Records are what storage, detectors, findings and the console see.

use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;

use rsh_base::{CapturedCredential, CapturedSecret, ConnInfo};
use serde::{Deserialize, Serialize};

use crate::keys::KeyedHash;
use crate::seal::SealedSecret;
use crate::secret::{wipe_string, wipe_vec};
use crate::shape::ShapeFeatures;
use crate::timestamp::Timestamp;

/// Identifier of a credential record (`cred_` followed by 32 hex digits).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RecordId(String);

impl RecordId {
    /// A fresh identifier from `env`'s randomness.
    pub fn generate(env: &dyn rsh_base::Env) -> Self {
        Self(format!(
            "cred_{}",
            hex::encode(rsh_base::random_array::<16>(env))
        ))
    }

    /// Wraps an existing identifier (for records read back from storage).
    pub fn from_string(s: String) -> Self {
        Self(s)
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Source classes of docs/06 §4.4, as decided by the enrichment stage (or `unknown`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceClass {
    /// Not classified yet.
    #[default]
    Unknown,
    /// Published research scanner.
    ResearchScanner,
    /// The organisation's own declared tooling.
    OwnTooling,
    /// High-volume commodity bot.
    CommodityBot,
    /// One exploit, many targets.
    ExploitSprayer,
    /// Interactive, adaptive operator.
    HandsOnOperator,
    /// Uses organisation-specific names or credentials, touches branded decoys.
    Targeted,
}

/// Where and when an attempt was captured. Supplied by the caller (the farm), not by the
/// attacker; string fields are still truncated at intake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationContext {
    /// Capture time.
    pub observed_at: Timestamp,
    /// Decoy identifier.
    pub decoy_id: String,
    /// Product profile served, e.g. `fortinet-fortigate@7.2.4`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Engine protocol name: `ssh`, `smtp`, `http`, `smb`…
    pub service: String,
    /// Remote (attacker) address.
    pub source_ip: IpAddr,
    /// Remote port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_port: Option<u16>,
    /// Session identifier.
    pub session_id: String,
    /// Source class from enrichment.
    #[serde(default)]
    pub source_class: SourceClass,
    /// Whether the decoy is an internal tripwire (raises severity).
    #[serde(default)]
    pub internal_decoy: bool,
}

impl ObservationContext {
    /// Builds a context from the engine's connection identity.
    pub fn from_conn(
        conn: &ConnInfo,
        service: impl Into<String>,
        product: Option<String>,
        observed_at: Timestamp,
    ) -> Self {
        Self {
            observed_at,
            decoy_id: conn.decoy_id.clone(),
            product,
            service: service.into(),
            source_ip: conn.peer.ip(),
            source_port: Some(conn.peer.port()),
            session_id: conn.session_id.clone(),
            source_class: SourceClass::Unknown,
            internal_decoy: false,
        }
    }
}

/// One captured authentication attempt with its context: the input of the intake.
///
/// Holds the clear secret. `Debug` redacts it and dropping the observation zeroises it.
pub struct Observation {
    pub(crate) credential: CapturedCredential,
    pub(crate) context: ObservationContext,
    pub(crate) raw_username: Option<Vec<u8>>,
}

impl Observation {
    /// Wraps a captured credential.
    pub fn new(credential: CapturedCredential, context: ObservationContext) -> Self {
        Self {
            credential,
            context,
            raw_username: None,
        }
    }

    /// Supplies the user name exactly as it was on the wire, when it was not valid UTF-8
    /// (the `CapturedCredential` then holds a lossy rendering). Preferred over
    /// `credential.username` at intake.
    pub fn with_raw_username(mut self, bytes: Vec<u8>) -> Self {
        self.raw_username = Some(bytes);
        self
    }

    /// The capture context.
    pub fn context(&self) -> &ObservationContext {
        &self.context
    }

    /// The protocol mechanism.
    pub fn mechanism(&self) -> &str {
        &self.credential.mechanism
    }
}

impl fmt::Debug for Observation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Observation")
            .field("mechanism", &self.credential.mechanism)
            .field("username", &self.credential.username)
            .field("domain", &self.credential.domain)
            .field("secret", &"<redacted>")
            .field("context", &self.context)
            .finish()
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        wipe_captured_secret(&mut self.credential.secret);
    }
}

/// Zeroises every secret-bearing field of a captured secret.
pub(crate) fn wipe_captured_secret(secret: &mut CapturedSecret) {
    match secret {
        CapturedSecret::None => {}
        CapturedSecret::Plaintext { password } => wipe_string(password),
        CapturedSecret::PlaintextBytes { password } => wipe_vec(password),
        CapturedSecret::ChallengeResponse {
            challenge,
            response,
            crackable,
            ..
        } => {
            wipe_vec(challenge);
            wipe_vec(response);
            if let Some(c) = crackable {
                wipe_string(c);
            }
        }
        CapturedSecret::Hash { value, .. } => wipe_string(value),
        CapturedSecret::PublicKey { .. } => {}
    }
}

/// Attacker-supplied text kept losslessly up to a cap: the bytes as received (possibly not
/// UTF-8), and the original length when it was truncated.
///
/// Serialised as a plain JSON string when it is complete valid UTF-8; otherwise as an object
/// `{ "text": <lossy>, "hex": <raw bytes, when not UTF-8>, "original_len": n,
/// "truncated": bool }`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RawText {
    bytes: Vec<u8>,
    original_len: u64,
}

impl RawText {
    /// Keeps at most `cap` bytes of `input`. A valid UTF-8 input is cut on a character
    /// boundary so the kept prefix stays valid.
    pub fn new(input: &[u8], cap: usize) -> Self {
        let original_len = u64::try_from(input.len()).unwrap_or(u64::MAX);
        let mut end = input.len().min(cap);
        if end < input.len() && std::str::from_utf8(input).is_ok() {
            while end > 0 && !is_char_boundary(input, end) {
                end = end.saturating_sub(1);
            }
        }
        Self {
            bytes: input.get(..end).unwrap_or_default().to_vec(),
            original_len,
        }
    }

    /// The kept bytes, exactly as received.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The kept bytes as UTF-8, if valid.
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.bytes).ok()
    }

    /// A lossy rendering for display.
    pub fn to_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }

    /// Length of the value as received.
    pub fn original_len(&self) -> u64 {
        self.original_len
    }

    /// Whether bytes were dropped.
    pub fn is_truncated(&self) -> bool {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX) < self.original_len
    }
}

fn is_char_boundary(b: &[u8], i: usize) -> bool {
    match b.get(i) {
        None => true,
        // Not a UTF-8 continuation byte.
        Some(&x) => (x & 0xC0) != 0x80,
    }
}

impl fmt::Debug for RawText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.to_lossy())?;
        if self.is_truncated() {
            write!(f, "(truncated from {})", self.original_len)?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum RawTextRepr {
    Text(String),
    Full {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hex: Option<String>,
        original_len: u64,
        truncated: bool,
    },
}

impl Serialize for RawText {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.as_str() {
            Some(text) if !self.is_truncated() => RawTextRepr::Text(text.to_owned()).serialize(s),
            other => RawTextRepr::Full {
                text: self.to_lossy().into_owned(),
                hex: other.is_none().then(|| hex::encode(&self.bytes)),
                original_len: self.original_len,
                truncated: self.is_truncated(),
            }
            .serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for RawText {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match RawTextRepr::deserialize(d)? {
            RawTextRepr::Text(t) => {
                let original_len = u64::try_from(t.len()).unwrap_or(u64::MAX);
                Ok(Self {
                    bytes: t.into_bytes(),
                    original_len,
                })
            }
            RawTextRepr::Full {
                text,
                hex: h,
                original_len,
                ..
            } => {
                let bytes = match h {
                    Some(h) => hex::decode(h).map_err(serde::de::Error::custom)?,
                    None => text.into_bytes(),
                };
                Ok(Self {
                    bytes,
                    original_len,
                })
            }
        }
    }
}

/// What kind of secret an attempt carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// No secret (anonymous, user-name probe).
    None,
    /// A clear-text password (UTF-8 or not).
    Plaintext,
    /// A challenge–response exchange (NTLM, SCRAM, MySQL native…).
    ChallengeResponse,
    /// A password hash sent as such.
    Hash,
    /// A public key (not secret; only its fingerprint is kept).
    PublicKey,
}

/// The protected form of an attempted secret. Contains no clear text.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProtectedSecret {
    /// Kind of secret.
    pub kind: SecretKind,
    /// Scheme of a challenge–response or hash, algorithm of a public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// Keyed hash of the full secret, for grouping and equality.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_hash: Option<KeyedHash>,
    /// Keyed hash of the (canonical user name, secret) pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_hash: Option<KeyedHash>,
    /// Shape features of a clear-text password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<ShapeFeatures>,
    /// The AEAD-sealed clear material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<SealedSecret>,
    /// SHA-256 fingerprint of an offered public key (public data).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_fingerprint: Option<String>,
    /// Length of the secret as received, in bytes.
    pub original_len: u64,
    /// Whether the sealed copy was truncated to the intake limit (the hash covers the full
    /// value).
    pub truncated: bool,
    /// Whether the sealed material includes an offline-cracking line.
    pub crackable: bool,
}

/// The stored, protected form of one attempt.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialRecord {
    /// Record identifier (bound into the AEAD associated data).
    pub record_id: RecordId,
    /// Record format version.
    pub schema_version: u16,
    /// Capture context.
    pub context: ObservationContext,
    /// Protocol mechanism (`password`, `ntlm`, `basic`…).
    pub mechanism: RawText,
    /// User name as received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<RawText>,
    /// Domain, realm or database as received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<RawText>,
    /// Client-declared workstation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workstation: Option<RawText>,
    /// Keyed hash of the canonical user name (see [`crate::names::canonical_key`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_hash: Option<KeyedHash>,
    /// The protected secret.
    pub secret: ProtectedSecret,
    /// Hashes of the same attempt under other peppers, during the dual-hash period of a
    /// pepper rotation (see [`crate::intake::PepperRotation`]). Empty otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alt_hashes: Vec<AltHashes>,
}

/// Keyed hashes of one attempt under a pepper other than the current one (dual-hash period).
/// Computed in the same intake pass as the record's own hashes; never the clear secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AltHashes {
    /// Pepper used.
    pub pepper_id: crate::keys::KeyId,
    /// Keyed hash of the canonical user name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_hash: Option<KeyedHash>,
    /// Keyed hash of the full secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_hash: Option<KeyedHash>,
    /// Keyed hash of the (canonical user name, secret) pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_hash: Option<KeyedHash>,
}

impl CredentialRecord {
    /// The user name for display (lossy, possibly truncated), or an empty string.
    pub fn username_display(&self) -> Cow<'_, str> {
        self.username
            .as_ref()
            .map(RawText::to_lossy)
            .unwrap_or(Cow::Borrowed(""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_text_round_trips_and_keeps_bytes() {
        let t = RawText::new(b"admin", 16);
        assert_eq!(serde_json::to_string(&t).unwrap_or_default(), "\"admin\"");
        let bad = RawText::new(&[0x61, 0xff, 0x62], 16);
        let json = serde_json::to_string(&bad).unwrap_or_default();
        assert!(json.contains("\"hex\":\"61ff62\""), "{json}");
        let back: RawText = serde_json::from_str(&json).expect("parse");
        assert_eq!(back.as_bytes(), &[0x61, 0xff, 0x62]);
        let long = RawText::new("ééé".as_bytes(), 3);
        assert_eq!(long.as_str(), Some("é"));
        assert!(long.is_truncated());
        assert_eq!(long.original_len(), 6);
    }

    #[test]
    fn observation_debug_redacts_secret() {
        let obs = Observation::new(
            CapturedCredential {
                mechanism: "password".into(),
                username: Some("root".into()),
                domain: None,
                workstation: None,
                secret: CapturedSecret::Plaintext {
                    password: "Tr0ub4dor&3".into(),
                },
            },
            ObservationContext::from_conn(&ConnInfo::for_test(), "ssh", None, Timestamp::default()),
        );
        let dbg = format!("{obs:?}");
        assert!(!dbg.contains("Tr0ub4dor"));
        assert!(dbg.contains("root"));
    }
}
