//! The API key: loaded from an environment variable or a permission-checked file, never from
//! the command line or a tool argument, redacted in `Debug`, and never logged.

use std::fmt;
use std::io::Read;
use std::path::Path;

use reqwest::header::HeaderValue;

use crate::config::{EnvSource, KeySource};

/// Longest key file read.
const MAX_KEY_FILE_BYTES: u64 = 8192;
/// Shortest and longest accepted key.
const KEY_LEN: std::ops::RangeInclusive<usize> = 8..=4096;

/// Why a key could not be loaded. The messages never contain the key.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The environment variable is not set.
    #[error("the API key variable `{0}` is not set")]
    MissingEnv(String),
    /// The file cannot be read.
    #[error("the API key file cannot be read: {0}")]
    File(String),
    /// The file is readable or writable by group or others.
    #[error(
        "the API key file is accessible to group or others (mode {0:o}); restrict it to the owner (chmod 600)"
    )]
    Permissions(u32),
    /// The value is malformed.
    #[error("the API key is malformed: {0}")]
    Malformed(&'static str),
}

/// A bearer credential for the API (an `rshk_…` API key or an access token).
#[derive(Clone)]
pub struct ApiKey(String);

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(<redacted>)")
    }
}

impl ApiKey {
    /// Loads the key from `source`.
    pub fn load(source: &KeySource, env: &dyn EnvSource) -> Result<Self, KeyError> {
        match source {
            KeySource::Env(name) => {
                let v = env
                    .var(name)
                    .ok_or_else(|| KeyError::MissingEnv(name.clone()))?;
                Self::parse(&v)
            }
            KeySource::File(path) => Self::from_file(path),
        }
    }

    /// Reads the key from a file that only its owner can access (checked on Unix).
    pub fn from_file(path: &Path) -> Result<Self, KeyError> {
        let file = std::fs::File::open(path).map_err(|e| KeyError::File(e.kind().to_string()))?;
        let meta = file
            .metadata()
            .map_err(|e| KeyError::File(e.kind().to_string()))?;
        if !meta.is_file() {
            return Err(KeyError::File("not a regular file".into()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o7777;
            if mode & 0o077 != 0 {
                return Err(KeyError::Permissions(mode));
            }
        }
        if meta.len() > MAX_KEY_FILE_BYTES {
            return Err(KeyError::Malformed("the file is too large"));
        }
        let mut buf = String::new();
        file.take(MAX_KEY_FILE_BYTES)
            .read_to_string(&mut buf)
            .map_err(|_| KeyError::Malformed("the file is not UTF-8 text"))?;
        Self::parse(&buf)
    }

    /// Validates a key value: visible ASCII only, 8 to 4096 bytes, surrounding white space
    /// removed.
    pub fn parse(raw: &str) -> Result<Self, KeyError> {
        let v = raw.trim_matches(|c: char| c.is_ascii_whitespace());
        if !KEY_LEN.contains(&v.len()) {
            return Err(KeyError::Malformed("length outside 8..=4096 bytes"));
        }
        if !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(KeyError::Malformed(
                "only visible ASCII characters are allowed",
            ));
        }
        Ok(Self(v.to_owned()))
    }

    /// The `Authorization` header value, marked sensitive so `http` never prints it.
    pub(crate) fn header_value(&self) -> Option<HeaderValue> {
        let mut h = HeaderValue::from_str(&format!("Bearer {}", self.0)).ok()?;
        h.set_sensitive(true);
        Some(h)
    }

    /// The raw value, for scrubbing it out of anything this server writes.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }

    /// True for a key in the API's own `rshk_…` format.
    pub fn is_api_key(&self) -> bool {
        self.0.starts_with("rshk_")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let k = ApiKey::parse("rshk_secretvalue123").ok();
        let d = format!("{k:?}");
        assert!(!d.contains("secretvalue"));
        assert!(d.contains("redacted"));
    }

    #[test]
    fn malformed_keys_are_refused_without_echo() {
        for bad in ["short", "rshk_with space inside", "rshk_\u{1b}abcdefgh"] {
            let e = ApiKey::parse(bad)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(!e.is_empty());
            assert!(!e.contains("rshk_"));
        }
        assert!(ApiKey::parse("  rshk_abcdefgh\n").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn key_file_permissions_are_checked() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().ok();
        let Some(dir) = dir else { return };
        let p = dir.path().join("key");
        assert!(std::fs::write(&p, "rshk_filekey1234\n").is_ok());
        assert!(std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).is_ok());
        assert!(matches!(
            ApiKey::from_file(&p),
            Err(KeyError::Permissions(0o644))
        ));
        assert!(std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).is_ok());
        let k = ApiKey::from_file(&p).ok();
        assert_eq!(k.as_ref().map(ApiKey::expose), Some("rshk_filekey1234"));
    }
}
