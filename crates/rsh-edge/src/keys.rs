//! WireGuard keys: loading with permission checks, redaction, zeroisation.
//!
//! The private key is the only secret a sensor holds (docs/07 §4). It is read from a file
//! that must not be readable by group or others, is never printed (`Debug` is redacted, no
//! `Display`, no `Serialize`), and is wiped from memory when dropped.

use std::fmt;
use std::io::Read;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Largest key file accepted (a WireGuard key is 44 base64 characters plus a newline).
pub const MAX_KEY_FILE: u64 = 256;

/// Errors loading keys.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("key file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("key file {path} is not a regular file")]
    NotRegular { path: String },
    #[error("key file {path} has mode {mode:o}: group and others must have no access (chmod 600)")]
    Permissions { path: String, mode: u32 },
    #[error("key file {path} is larger than {MAX_KEY_FILE} bytes")]
    TooLarge { path: String },
    #[error("key is not 32 bytes of base64")]
    Format,
}

/// A 32-byte X25519 private key. Redacted in `Debug`, zeroised on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrivateKey([u8; 32]);

impl PrivateKey {
    /// Wraps raw key bytes (the caller's copy should be zeroised by the caller).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a base64 key (WireGuard text format). Surrounding whitespace is ignored.
    pub fn from_base64(text: &str) -> Result<Self, KeyError> {
        let mut decoded = Zeroizing::new(B64.decode(text.trim()).map_err(|_| KeyError::Format)?);
        let arr: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| KeyError::Format)?;
        decoded.zeroize();
        Ok(Self(arr))
    }

    /// Generates a key from `env`'s randomness, clamped as X25519 requires.
    pub fn generate(env: &dyn rsh_base::Env) -> Self {
        let mut bytes = [0u8; 32];
        env.fill_random(&mut bytes);
        if let Some(first) = bytes.first_mut() {
            *first &= 248;
        }
        if let Some(last) = bytes.last_mut() {
            *last = (*last & 127) | 64;
        }
        let key = Self(bytes);
        bytes.zeroize();
        key
    }

    /// The matching public key.
    pub fn public_key(&self) -> PublicKey {
        let secret = self.to_static_secret();
        PublicKey(boringtun::x25519::PublicKey::from(&secret).to_bytes())
    }

    /// The key as boringtun wants it. `StaticSecret` zeroises itself on drop.
    pub fn to_static_secret(&self) -> boringtun::x25519::StaticSecret {
        boringtun::x25519::StaticSecret::from(self.0)
    }

    /// Base64 text, in a zeroising buffer (for writing a freshly generated key to a file).
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(B64.encode(self.0))
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}

/// A 32-byte X25519 public key; serialised as base64 text.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    /// Parses base64 text.
    pub fn from_base64(text: &str) -> Result<Self, KeyError> {
        let decoded = B64.decode(text.trim()).map_err(|_| KeyError::Format)?;
        let arr: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| KeyError::Format)?;
        Ok(Self(arr))
    }

    /// Base64 text.
    pub fn to_base64(&self) -> String {
        B64.encode(self.0)
    }

    /// As boringtun wants it.
    pub fn to_x25519(&self) -> boringtun::x25519::PublicKey {
        boringtun::x25519::PublicKey::from(self.0)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_base64())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64())
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        PublicKey::from_base64(&s).map_err(serde::de::Error::custom)
    }
}

/// Checks that `path` is a regular file no larger than [`MAX_KEY_FILE`] and, on Unix, that
/// group and others have no permission bits.
pub fn check_secret_file(path: &Path) -> Result<(), KeyError> {
    let shown = path.display().to_string();
    let meta = std::fs::metadata(path).map_err(|source| KeyError::Io {
        path: shown.clone(),
        source,
    })?;
    if !meta.is_file() {
        return Err(KeyError::NotRegular { path: shown });
    }
    if meta.len() > MAX_KEY_FILE {
        return Err(KeyError::TooLarge { path: shown });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeyError::Permissions { path: shown, mode });
        }
    }
    Ok(())
}

fn read_secret_text(path: &Path) -> Result<Zeroizing<String>, KeyError> {
    check_secret_file(path)?;
    let shown = path.display().to_string();
    let file = std::fs::File::open(path).map_err(|source| KeyError::Io {
        path: shown.clone(),
        source,
    })?;
    let mut text = Zeroizing::new(String::new());
    file.take(MAX_KEY_FILE + 1)
        .read_to_string(&mut text)
        .map_err(|source| KeyError::Io {
            path: shown.clone(),
            source,
        })?;
    if text.len() as u64 > MAX_KEY_FILE {
        return Err(KeyError::TooLarge { path: shown });
    }
    Ok(text)
}

/// Loads a private key from a file (base64 text, WireGuard format) after the permission check.
pub fn load_private_key(path: &Path) -> Result<PrivateKey, KeyError> {
    let text = read_secret_text(path)?;
    PrivateKey::from_base64(&text)
}

/// Loads a 32-byte pre-shared key (base64) from a file, with the same checks.
pub fn load_preshared_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let text = read_secret_text(path)?;
    let decoded = Zeroizing::new(B64.decode(text.trim()).map_err(|_| KeyError::Format)?);
    let arr: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| KeyError::Format)?;
    Ok(Zeroizing::new(arr))
}

/// Writes `key` to a new file with mode 0600 (refuses to overwrite).
pub fn write_private_key(path: &Path, key: &PrivateKey) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    let text = key.to_base64();
    f.write_all(text.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let k = PrivateKey::from_bytes([7u8; 32]);
        let shown = format!("{k:?}");
        assert!(!shown.contains("BwcH"), "{shown}");
        assert_eq!(shown, "PrivateKey(<redacted>)");
    }

    #[test]
    fn round_trip_and_public_key() {
        let env = rsh_base::TestEnv::default();
        let k = PrivateKey::generate(&env);
        let again = PrivateKey::from_base64(&k.to_base64()).expect("parses");
        assert_eq!(k.public_key(), again.public_key());
        let pk = k.public_key();
        assert_eq!(PublicKey::from_base64(&pk.to_base64()).expect("parses"), pk);
        assert!(PrivateKey::from_base64("not base64!").is_err());
        assert!(PrivateKey::from_base64("AAAA").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn file_permissions_are_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sensor.key");
        let env = rsh_base::TestEnv::default();
        let k = PrivateKey::generate(&env);
        write_private_key(&path, &k).expect("writes");
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded = load_private_key(&path).expect("loads");
        assert_eq!(loaded.public_key(), k.public_key());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(matches!(
            load_private_key(&path),
            Err(KeyError::Permissions { .. })
        ));
        // Refuses to overwrite.
        assert!(write_private_key(&path, &k).is_err());
        // Directories and oversized files are refused.
        assert!(matches!(
            load_private_key(dir.path()),
            Err(KeyError::NotRegular { .. })
        ));
        let big = dir.path().join("big.key");
        std::fs::write(&big, vec![b'A'; 1000]).expect("write");
        std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(matches!(
            load_private_key(&big),
            Err(KeyError::TooLarge { .. })
        ));
    }
}
