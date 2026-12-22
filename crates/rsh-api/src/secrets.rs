//! The durable secret box: seals what the API stores and must read back (honeytoken values,
//! webhook signing secrets, integration secrets) with keys from a file, so that a restart or a
//! second process reads what the first one wrote.
//!
//! # Key file
//!
//! ```text
//! # The first key seals. The others only open what was sealed with them.
//! 2027-01  <64 hexadecimal characters>
//! 2026-12  <64 hexadecimal characters>
//! ```
//!
//! A key is an identifier (1–32 of `A-Z a-z 0-9 . _ -`) and 32 random bytes in hexadecimal
//! (`openssl rand -hex 32`). The file may be read by its owner and its group only, and written
//! by its owner only (`0600`, or `0440` for a mounted secret).
//!
//! **Rotation:** add the new key as the first line, restart, re-seal what is stored
//! (`resealSecrets`), and drop the old line once nothing is left under it.
//!
//! # Format
//!
//! ChaCha20-Poly1305 with a random 96-bit nonce. The context a value was sealed under and the
//! key identifier are authenticated with it. Callers put the record in the context
//! (`rshoney.webhook.secret/whk_…`), so a sealed value copied to another record does not open.

use std::path::Path;
use std::sync::Arc;

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hmac;
use rsh_base::{BoxFuture, Env};
use rsh_core::event::SealedSecret;
use rsh_core::ports::{PortError, SecretBox};

use crate::error::ApiError;

/// Algorithm name of the values this box seals.
pub const ALGORITHM: &str = "rsh-api-chacha20poly1305-v1";
/// Longest value sealed (64 KiB).
pub const MAX_PLAINTEXT: usize = 64 << 10;
/// Most keys in a file.
pub const MAX_KEYS: usize = 16;
/// Largest key file read.
pub const MAX_FILE_BYTES: u64 = 64 << 10;
/// Start of the error for a value sealed with a key this box does not hold.
const UNKNOWN_KEY: &str = "sealed with key";

/// The keys of a key file could not be used. The message never carries key material.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct KeyFileError(String);

fn err(m: impl Into<String>) -> KeyFileError {
    KeyFileError(m.into())
}

struct Key {
    id: String,
    aead: LessSafeKey,
    hash: hmac::Key,
}

impl Key {
    fn new(id: &str, master: &[u8]) -> Result<Self, KeyFileError> {
        let root = hmac::Key::new(hmac::HMAC_SHA256, master);
        let sealing = hmac::sign(&root, b"rsh-api sealing v1: encryption");
        let hashing = hmac::sign(&root, b"rsh-api sealing v1: keyed hash");
        let aead = UnboundKey::new(&CHACHA20_POLY1305, sealing.as_ref())
            .map_err(|_| err("the key could not be prepared"))?;
        Ok(Self {
            id: id.to_owned(),
            aead: LessSafeKey::new(aead),
            hash: hmac::Key::new(hmac::HMAC_SHA256, hashing.as_ref()),
        })
    }
}

/// A [`SecretBox`] over the keys of a key file.
pub struct KeyFileSecretBox {
    /// The sealing key first.
    keys: Vec<Key>,
    env: Arc<dyn Env>,
}

impl std::fmt::Debug for KeyFileSecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyFileSecretBox")
            .field("keys", &self.key_ids())
            .finish_non_exhaustive()
    }
}

/// Binds the context and the key identifier; lengths first, so the two cannot be re-cut.
fn associated(context: &str, key_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        context
            .len()
            .saturating_add(key_id.len())
            .saturating_add(16),
    );
    for part in [context, key_id] {
        out.extend_from_slice(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

impl KeyFileSecretBox {
    /// Reads and checks the key file at `path`.
    pub fn load(path: &Path, env: Arc<dyn Env>) -> Result<Self, KeyFileError> {
        use std::io::Read as _;
        let at = |m: String| err(format!("{}: {m}", path.display()));
        let file = std::fs::File::open(path).map_err(|e| at(e.to_string()))?;
        // The opened file is the one checked (a mounted secret is reached through a link).
        let meta = file.metadata().map_err(|e| at(e.to_string()))?;
        if !meta.is_file() {
            return Err(at("not a regular file".into()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o027 != 0 {
                return Err(at(format!(
                    "mode {mode:04o} lets others read it or the group write it: use 0600, or \
                     0440 for a mounted secret"
                )));
            }
        }
        let mut text = String::new();
        file.take(MAX_FILE_BYTES.saturating_add(1))
            .read_to_string(&mut text)
            .map_err(|_| at("not a readable text file".into()))?;
        if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
            return Err(at(format!("larger than {MAX_FILE_BYTES} bytes")));
        }
        Self::parse(&text, env).map_err(|e| at(e.0))
    }

    /// The box of a key file's text.
    pub fn parse(text: &str, env: Arc<dyn Env>) -> Result<Self, KeyFileError> {
        let mut keys: Vec<Key> = Vec::new();
        for (number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let number = number.saturating_add(1);
            // Messages name the line, never what is on it.
            let bad = |what: &str| err(format!("line {number}: {what}"));
            let mut parts = line.split_ascii_whitespace();
            let (Some(id), Some(secret), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(bad(
                    "expects a key identifier and 64 hexadecimal characters",
                ));
            };
            if id.len() > 32
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(bad("the identifier is 1 to 32 of A-Z a-z 0-9 . _ -"));
            }
            let mut master = [0u8; 32];
            if hex::decode_to_slice(secret, &mut master).is_err() {
                return Err(bad("the key is 64 hexadecimal characters"));
            }
            if master.iter().all(|b| *b == master[0]) {
                return Err(bad("the key is one repeated byte: draw it at random"));
            }
            if keys.iter().any(|k| k.id == id) {
                return Err(bad("the identifier is already used"));
            }
            if keys.len() >= MAX_KEYS {
                return Err(bad("too many keys"));
            }
            keys.push(Key::new(id, &master)?);
        }
        if keys.is_empty() {
            return Err(err("no key"));
        }
        Ok(Self { keys, env })
    }

    /// The identifiers, the sealing key first.
    pub fn key_ids(&self) -> Vec<&str> {
        self.keys.iter().map(|k| k.id.as_str()).collect()
    }

    fn sealing(&self) -> Result<&Key, PortError> {
        self.keys
            .first()
            .ok_or_else(|| PortError::Invalid("no sealing key".into()))
    }

    fn seal_now(&self, context: &str, plaintext: &[u8]) -> Result<SealedSecret, PortError> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(PortError::LimitExceeded {
                what: "plaintext size",
                limit: u64::try_from(MAX_PLAINTEXT).unwrap_or(u64::MAX),
            });
        }
        let key = self.sealing()?;
        let nonce: [u8; NONCE_LEN] = rsh_base::random_array(self.env.as_ref());
        let mut data = plaintext.to_vec();
        key.aead
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(associated(context, &key.id)),
                &mut data,
            )
            .map_err(|_| PortError::Invalid("the value could not be sealed".into()))?;
        Ok(SealedSecret {
            key_id: key.id.clone(),
            algorithm: ALGORITHM.to_owned(),
            nonce: hex::encode(nonce),
            ciphertext: hex::encode(data),
        })
    }

    fn open_now(&self, context: &str, sealed: &SealedSecret) -> Result<Vec<u8>, PortError> {
        let Some(key) = self.keys.iter().find(|k| k.id == sealed.key_id) else {
            return Err(PortError::Invalid(format!(
                "{UNKNOWN_KEY} `{}`, which is not in this server's key file (it holds {})",
                crate::error::clip(&sealed.key_id, 32),
                self.key_ids().join(", ")
            )));
        };
        if sealed.algorithm != ALGORITHM {
            return Err(PortError::Invalid("unsupported algorithm".into()));
        }
        let broken = || PortError::Invalid("the sealed value is damaged or was moved".into());
        // Bounded before decoding: the tag adds 16 bytes.
        if sealed.ciphertext.len() > (MAX_PLAINTEXT.saturating_add(16)).saturating_mul(2) {
            return Err(broken());
        }
        let mut nonce = [0u8; NONCE_LEN];
        hex::decode_to_slice(&sealed.nonce, &mut nonce).map_err(|_| broken())?;
        let mut data = hex::decode(&sealed.ciphertext).map_err(|_| broken())?;
        let n = key
            .aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(associated(context, &key.id)),
                &mut data,
            )
            .map_err(|_| broken())?
            .len();
        data.truncate(n);
        Ok(data)
    }
}

impl SecretBox for KeyFileSecretBox {
    fn seal<'a>(
        &'a self,
        context: &'a str,
        plaintext: &'a [u8],
    ) -> BoxFuture<'a, Result<SealedSecret, PortError>> {
        Box::pin(async move { self.seal_now(context, plaintext) })
    }

    fn open<'a>(
        &'a self,
        context: &'a str,
        sealed: &'a SealedSecret,
    ) -> BoxFuture<'a, Result<Vec<u8>, PortError>> {
        Box::pin(async move { self.open_now(context, sealed) })
    }

    /// HMAC-SHA256 under the sealing key: after a rotation, new hashes differ from old ones
    /// until the values are re-sealed.
    fn keyed_hash<'a>(
        &'a self,
        context: &'a str,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<String, PortError>> {
        Box::pin(async move {
            let mut mac = hmac::Context::with_key(&self.sealing()?.hash);
            mac.update(
                &u64::try_from(context.len())
                    .unwrap_or(u64::MAX)
                    .to_be_bytes(),
            );
            mac.update(context.as_bytes());
            mac.update(data);
            Ok(hex::encode(mac.sign()))
        })
    }
}

/// The problem a request gets when a stored secret does not open. A key missing from the key
/// file is said so (identifiers are not secret); anything else is logged, not told.
pub fn open_problem(e: &PortError) -> ApiError {
    match e {
        PortError::Invalid(m) if m.starts_with(UNKNOWN_KEY) => {
            tracing::error!(error = %m, "a stored secret was sealed with a key this server lacks");
            ApiError::unavailable().detail(format!("the stored secret was {m}"))
        }
        e => {
            tracing::error!(error = %e, "a stored secret did not open");
            ApiError::unavailable().detail("the secret service is unavailable")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rsh_base::TestEnv;

    fn env() -> Arc<dyn Env> {
        Arc::new(TestEnv::new(1_767_225_600, 3))
    }

    const OLD: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const NEW: &str = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f";

    fn one() -> KeyFileSecretBox {
        KeyFileSecretBox::parse(&format!("old {OLD}\n"), env()).unwrap()
    }

    fn rotated() -> KeyFileSecretBox {
        KeyFileSecretBox::parse(&format!("# rotated\nnew {NEW}\n\nold {OLD}\n"), env()).unwrap()
    }

    #[tokio::test]
    async fn a_second_process_with_the_same_file_opens_and_another_key_does_not() {
        let sealed = one().seal("ctx", b"value").await.unwrap();
        assert_eq!(sealed.key_id, "old");
        assert_eq!(sealed.algorithm, ALGORITHM);
        assert_eq!(one().open("ctx", &sealed).await.unwrap(), b"value");
        // Another context, another key under the same name, a damaged value: refused.
        assert!(one().open("other", &sealed).await.is_err());
        let impostor = KeyFileSecretBox::parse(&format!("old {NEW}"), env()).unwrap();
        assert!(impostor.open("ctx", &sealed).await.is_err());
        let mut damaged = sealed.clone();
        let flipped = if damaged.ciphertext.starts_with('0') {
            "1"
        } else {
            "0"
        };
        damaged.ciphertext.replace_range(..1, flipped);
        assert!(one().open("ctx", &damaged).await.is_err());
        let mut renamed = sealed;
        renamed.key_id = "new".into();
        assert!(rotated().open("ctx", &renamed).await.is_err());
    }

    #[tokio::test]
    async fn rotation_seals_with_the_new_key_and_still_opens_the_old() {
        let before = one().seal("ctx", b"value").await.unwrap();
        let after = rotated();
        assert_eq!(after.open("ctx", &before).await.unwrap(), b"value");
        let fresh = after.seal("ctx", b"value").await.unwrap();
        assert_eq!(fresh.key_id, "new");
        // The old file does not know the new key, and says which one is missing.
        let e = one().open("ctx", &fresh).await.unwrap_err();
        let detail = open_problem(&e).problem().detail.unwrap();
        assert!(detail.contains("`new`"), "{detail}");
        assert!(!detail.contains(OLD), "{detail}");
        // Hashes follow the sealing key.
        let h1 = one().keyed_hash("ctx", b"v").await.unwrap();
        assert_eq!(h1, one().keyed_hash("ctx", b"v").await.unwrap());
        assert_ne!(h1, after.keyed_hash("ctx", b"v").await.unwrap());
        assert_ne!(h1, one().keyed_hash("ctx2", b"v").await.unwrap());
    }

    #[test]
    fn key_files_are_checked_without_echoing_keys() {
        for text in [
            "",
            "# only a comment",
            "old",
            "old 1234",
            &format!("old {OLD} extra"),
            &format!("bad/id {OLD}"),
            &format!("{} {OLD}", "x".repeat(33)),
            &format!("a {OLD}\na {NEW}"),
            &format!("a {}", "00".repeat(32)),
            &(0..17).map(|i| format!("k{i} {OLD}\n")).collect::<String>(),
        ] {
            let e = KeyFileSecretBox::parse(text, env())
                .unwrap_err()
                .to_string();
            assert!(!e.contains(OLD) && !e.contains(NEW), "{e}");
        }
        assert_eq!(rotated().key_ids(), ["new", "old"]);
        assert!(!format!("{:?}", rotated()).contains(OLD));
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "rsh-api-sealing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sealing.keys");
        std::fs::write(&path, format!("k {OLD}\n")).unwrap();
        let mode = |m: u32| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
            KeyFileSecretBox::load(&path, env())
        };
        for good in [0o600, 0o400, 0o440, 0o640] {
            assert!(mode(good).is_ok(), "{good:o}");
        }
        for bad in [0o644, 0o604, 0o660, 0o620, 0o777] {
            let e = mode(bad).unwrap_err().to_string();
            assert!(e.contains("0600") && !e.contains(OLD), "{bad:o}: {e}");
        }
        assert!(KeyFileSecretBox::load(&dir, env()).is_err());
        assert!(KeyFileSecretBox::load(&dir.join("absent"), env()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn any_key_file_text_is_answered(text in "\\PC{0,200}|([a-z0-9#. -]{0,80}\n){0,6}") {
            let _ = KeyFileSecretBox::parse(&text, env());
        }

        #[test]
        fn any_sealed_value_is_answered(
            key_id in "old|new|\\PC{0,40}",
            algorithm in prop_oneof![Just(ALGORITHM.to_owned()), "\\PC{0,20}"],
            nonce in "[0-9a-f]{24}|\\PC{0,30}",
            ciphertext in "[0-9a-f]{0,80}|\\PC{0,40}",
        ) {
            let sealed = SealedSecret { key_id, algorithm, nonce, ciphertext };
            prop_assert!(one().open_now("ctx", &sealed).is_err());
        }

        #[test]
        fn what_is_sealed_opens(context in "\\PC{0,60}", value in proptest::collection::vec(any::<u8>(), 0..300)) {
            let b = one();
            let sealed = b.seal_now(&context, &value).unwrap();
            prop_assert_eq!(b.open_now(&context, &sealed).unwrap(), value);
        }
    }
}
