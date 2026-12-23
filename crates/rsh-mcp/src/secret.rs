//! Secrets: the API key, the HTTP transport's bearer token and the proxy credentials. They are
//! loaded from an environment variable or from a file that only the user running this server
//! owns and can access, never from the command line or a tool argument. They live in zeroised
//! buffers, are redacted in `Debug`, and are never logged.

use std::fmt;
use std::io::Read;
use std::path::Path;

use reqwest::header::HeaderValue;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{EnvSource, KeySource};

/// Longest secret file read.
const MAX_KEY_FILE_BYTES: u64 = 8192;
/// Shortest and longest accepted key.
const KEY_LEN: std::ops::RangeInclusive<usize> = 8..=4096;
/// Shortest and longest accepted HTTP bearer token.
const TOKEN_LEN: std::ops::RangeInclusive<usize> = 32..=4096;

/// Why a secret could not be loaded. The messages never contain the secret.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The environment variable is not set.
    #[error("the secret variable `{0}` is not set")]
    MissingEnv(String),
    /// The file cannot be read.
    #[error("the secret file cannot be read: {0}")]
    File(String),
    /// The file is readable or writable by group or others.
    #[error(
        "the secret file is accessible to group or others (mode {0:o}); restrict it to the owner (chmod 600)"
    )]
    Permissions(u32),
    /// The file belongs to another user.
    #[error(
        "the secret file belongs to user {owner}, not to the user running this server ({euid})"
    )]
    Owner {
        /// Owner of the file.
        owner: u32,
        /// Effective user of this process.
        euid: u32,
    },
    /// The value is malformed.
    #[error("the secret is malformed: {0}")]
    Malformed(&'static str),
}

/// Reads a secret from `source`: the variable's value, or the file's content (checked by
/// [`read_secret_file`]). The buffer is zeroised when dropped.
pub fn load_secret(source: &KeySource, env: &dyn EnvSource) -> Result<Zeroizing<String>, KeyError> {
    match source {
        KeySource::Env(name) => env
            .var(name)
            .map(Zeroizing::new)
            .ok_or_else(|| KeyError::MissingEnv(name.clone())),
        KeySource::File(path) => read_secret_file(path),
    }
}

/// Reads a secret file that is a regular file, at most 8 KiB, and (on Unix) owned by the
/// effective user of this process and not accessible to group or others.
pub fn read_secret_file(path: &Path) -> Result<Zeroizing<String>, KeyError> {
    let file = std::fs::File::open(path).map_err(|e| KeyError::File(e.kind().to_string()))?;
    let meta = file
        .metadata()
        .map_err(|e| KeyError::File(e.kind().to_string()))?;
    if !meta.is_file() {
        return Err(KeyError::File("not a regular file".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        check_access(
            meta.permissions().mode() & 0o7777,
            meta.uid(),
            rustix::process::geteuid().as_raw(),
        )?;
    }
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(KeyError::Malformed("the file is too large"));
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0)));
    file.take(MAX_KEY_FILE_BYTES)
        .read_to_end(&mut raw)
        .map_err(|e| KeyError::File(e.kind().to_string()))?;
    match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            e.into_bytes().zeroize();
            Err(KeyError::Malformed("the file is not UTF-8 text"))
        }
    }
}

/// Who may read a secret file: its owner alone, and that owner must be the user running this
/// server (`euid`).
#[cfg(unix)]
fn check_access(mode: u32, owner: u32, euid: u32) -> Result<(), KeyError> {
    if mode & 0o077 != 0 {
        return Err(KeyError::Permissions(mode));
    }
    if owner != euid {
        return Err(KeyError::Owner { owner, euid });
    }
    Ok(())
}

/// Trims ASCII white space and checks visible ASCII and a length range.
fn checked(raw: &str, len: std::ops::RangeInclusive<usize>) -> Result<Zeroizing<String>, KeyError> {
    let v = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    if !len.contains(&v.len()) {
        return Err(KeyError::Malformed("length outside the accepted range"));
    }
    if !v.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(KeyError::Malformed(
            "only visible ASCII characters are allowed",
        ));
    }
    Ok(Zeroizing::new(v.to_owned()))
}

/// A bearer credential for the API (an `rshk_…` API key or an access token).
#[derive(Clone)]
pub struct ApiKey(Zeroizing<String>);

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(<redacted>)")
    }
}

impl ApiKey {
    /// Loads the key from `source`.
    pub fn load(source: &KeySource, env: &dyn EnvSource) -> Result<Self, KeyError> {
        let raw = load_secret(source, env)?;
        Self::parse(&raw)
    }

    /// Reads the key from a file that only its owner can access (checked on Unix).
    pub fn from_file(path: &Path) -> Result<Self, KeyError> {
        let raw = read_secret_file(path)?;
        Self::parse(&raw)
    }

    /// Validates a key value: visible ASCII only, 8 to 4096 bytes, surrounding white space
    /// removed.
    pub fn parse(raw: &str) -> Result<Self, KeyError> {
        checked(raw, KEY_LEN).map(Self)
    }

    /// The `Authorization` header value, marked sensitive so `http` never prints it.
    pub(crate) fn header_value(&self) -> Option<HeaderValue> {
        let text = Zeroizing::new(format!("Bearer {}", self.0.as_str()));
        let mut h = HeaderValue::from_str(&text).ok()?;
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

/// The bearer token HTTP clients of the streamable-HTTP transport must present.
#[derive(Clone)]
pub struct HttpToken(Zeroizing<String>);

impl fmt::Debug for HttpToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HttpToken(<redacted>)")
    }
}

impl HttpToken {
    /// Loads the token from `source`.
    pub fn load(source: &KeySource, env: &dyn EnvSource) -> Result<Self, KeyError> {
        let raw = load_secret(source, env)?;
        Self::parse(&raw)
    }

    /// Validates a token: visible ASCII only, 32 to 4096 bytes, white space trimmed.
    pub fn parse(raw: &str) -> Result<Self, KeyError> {
        checked(raw, TOKEN_LEN).map(Self)
    }

    /// Whether an `Authorization` header value is `Bearer <this token>`. The comparison takes
    /// the same time wherever the first difference is.
    pub fn matches_header(&self, value: &[u8]) -> bool {
        let Some(scheme) = value.get(..7) else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case(b"bearer ") {
            return false;
        }
        let presented = value.get(7..).unwrap_or_default();
        constant_time_eq(presented, self.0.as_bytes())
    }
}

/// Equality whose time depends on the lengths only.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = u8::from(a.len() != b.len());
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0xff);
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Credentials for an HTTP proxy, read as `user:password`.
#[derive(Clone)]
pub struct ProxyCredentials {
    user: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyCredentials(<redacted>)")
    }
}

impl ProxyCredentials {
    /// Loads `user:password` from `source`.
    pub fn load(source: &KeySource, env: &dyn EnvSource) -> Result<Self, KeyError> {
        let raw = load_secret(source, env)?;
        let v = raw.trim_matches(|c: char| c.is_ascii_whitespace());
        if v.len() > 1024 || !v.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(KeyError::Malformed(
                "proxy credentials must be printable ASCII `user:password`",
            ));
        }
        let Some((user, password)) = v.split_once(':') else {
            return Err(KeyError::Malformed(
                "proxy credentials must be `user:password`",
            ));
        };
        if user.is_empty() {
            return Err(KeyError::Malformed("the proxy user name is empty"));
        }
        Ok(Self {
            user: Zeroizing::new(user.to_owned()),
            password: Zeroizing::new(password.to_owned()),
        })
    }

    /// User name and password.
    pub(crate) fn parts(&self) -> (&str, &str) {
        (&self.user, &self.password)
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

#[cfg(all(test, unix))]
mod access_tests {
    use super::*;

    #[test]
    fn only_the_owner_running_the_server_may_hold_a_secret() {
        for mode in [0o400, 0o600, 0o700, 0o4600] {
            assert!(check_access(mode, 1000, 1000).is_ok(), "{mode:o}");
        }
        for mode in [0o640, 0o604, 0o620, 0o610, 0o601, 0o677] {
            assert!(
                matches!(check_access(mode, 1000, 1000), Err(KeyError::Permissions(m)) if m == mode),
                "{mode:o}"
            );
        }
        for (owner, euid) in [(0, 1000), (1001, 1000), (1000, 0)] {
            assert!(matches!(
                check_access(0o600, owner, euid),
                Err(KeyError::Owner { .. })
            ));
        }
    }
}
