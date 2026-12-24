//! The bearer credential (an API key `rshk_…`, or any access token the API accepts).
//!
//! It comes from the environment variable [`ENV_KEY`] or from a file named by `--api-key-file`
//! or [`ENV_KEY_FILE`]; never from the command line. A key file readable or writable by group
//! or others, or owned by another user than the one running `rsh`, is refused. The key is held
//! in memory that is zeroed on drop, its `Debug` form is redacted, it has no `Display`, and no
//! error message ever contains it.
//!
//! Proxy credentials ([`ProxyCredentials`], `user:password`) follow the same rules: from
//! [`ENV_PROXY_CREDENTIALS`] or a file named by [`ENV_PROXY_CREDENTIALS_FILE`].

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

/// Environment variable holding the key itself.
pub const ENV_KEY: &str = "RSH_API_KEY";
/// Environment variable naming a key file.
pub const ENV_KEY_FILE: &str = "RSH_API_KEY_FILE";
/// Environment variable holding proxy credentials (`user:password`).
pub const ENV_PROXY_CREDENTIALS: &str = "RSH_PROXY_CREDENTIALS";
/// Environment variable naming a file of proxy credentials (`user:password`).
pub const ENV_PROXY_CREDENTIALS_FILE: &str = "RSH_PROXY_CREDENTIALS_FILE";
/// Longest key accepted, in bytes.
const MAX_KEY_BYTES: usize = 8192;
/// Longest proxy credentials accepted, in bytes.
const MAX_PROXY_CREDENTIALS: usize = 1024;

/// A bearer credential. Never printed.
pub struct ApiKey(Zeroizing<String>);

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(<redacted>)")
    }
}

impl ApiKey {
    /// Checks and wraps a key: surrounding whitespace is trimmed; the rest must be 1 to 8192
    /// visible ASCII characters (anything else could not be sent in a header).
    pub fn new(raw: Zeroizing<String>) -> Result<Self, CredentialError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CredentialError::Empty);
        }
        if trimmed.len() > MAX_KEY_BYTES {
            return Err(CredentialError::TooLong);
        }
        if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(CredentialError::BadCharacters);
        }
        Ok(ApiKey(Zeroizing::new(trimmed.to_owned())))
    }

    /// The key, for the `Authorization` header only.
    pub(crate) fn expose(&self) -> &str {
        self.0.as_str()
    }
}

/// Why no usable key was found. Messages name the source, never the value.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// Neither source is set.
    #[error(
        "no API key: set {ENV_KEY}, or name a key file with --api-key-file or {ENV_KEY_FILE} \
         (the key is never accepted on the command line)"
    )]
    Missing,
    /// Both sources are set.
    #[error("both {ENV_KEY} and a key file are set; use one")]
    Ambiguous,
    /// The key is empty.
    #[error("the API key is empty")]
    Empty,
    /// The key is too long.
    #[error("the API key is longer than {MAX_KEY_BYTES} bytes")]
    TooLong,
    /// The key has characters a header cannot carry.
    #[error("the API key contains characters other than visible ASCII")]
    BadCharacters,
    /// A file holding a secret is open to group or others.
    #[error(
        "the {what} {path} is accessible by group or others (mode {mode:o}); \
         restrict it with `chmod 600`"
    )]
    Permissions {
        /// Which file: `key file`, `password file`...
        what: &'static str,
        /// The file.
        path: String,
        /// Its permission bits.
        mode: u32,
    },
    /// A file holding a secret belongs to another user.
    #[error("the {what} {path} belongs to user {owner}, not to the user running rsh ({euid})")]
    Owner {
        /// Which file.
        what: &'static str,
        /// The file.
        path: String,
        /// Owner of the file.
        owner: u32,
        /// Effective user of this process.
        euid: u32,
    },
    /// Proxy credentials are not `user:password` of printable ASCII.
    #[error("the proxy credentials must be `user:password` (printable ASCII, at most 1024 bytes)")]
    ProxyCredentials,
    /// Both proxy credential sources are set.
    #[error("both {ENV_PROXY_CREDENTIALS} and {ENV_PROXY_CREDENTIALS_FILE} are set; use one")]
    ProxyAmbiguous,
    /// A file holding a secret cannot be used.
    #[error("cannot use the {what} {path}: {reason}")]
    Unreadable {
        /// Which file.
        what: &'static str,
        /// The file.
        path: String,
        /// Why.
        reason: String,
    },
}

/// What `rsh` calls the file of `--api-key-file` in a message.
const KEY_FILE: &str = "key file";

/// Loads the key: from the file named by `file_flag` (else by [`ENV_KEY_FILE`]) or from
/// [`ENV_KEY`]. `var` reads an environment variable.
pub fn load(
    var: &dyn Fn(&str) -> Option<String>,
    file_flag: Option<&Path>,
) -> Result<ApiKey, CredentialError> {
    let file: Option<PathBuf> = file_flag.map(Path::to_path_buf).or_else(|| {
        var(ENV_KEY_FILE)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });
    let env_key = var(ENV_KEY).filter(|s| !s.is_empty()).map(Zeroizing::new);
    match (file, env_key) {
        (Some(_), Some(_)) => Err(CredentialError::Ambiguous),
        (Some(path), None) => ApiKey::new(read_key_file(&path)?),
        (None, Some(k)) => ApiKey::new(k),
        (None, None) => Err(CredentialError::Missing),
    }
}

/// Reads a key file after checking (on the open file, so there is no race) that it is a
/// regular file with no permission bits for group or others.
pub fn read_key_file(path: &Path) -> Result<Zeroizing<String>, CredentialError> {
    read_owner_only(path, KEY_FILE, MAX_KEY_BYTES + 64)
}

/// The text of a file of at most `limit` bytes that only the user running `rsh` can read or
/// write. `what` names it in the errors.
fn read_owner_only(
    path: &Path,
    what: &'static str,
    limit: usize,
) -> Result<Zeroizing<String>, CredentialError> {
    let shown = crate::output::sanitize::sanitize(&path.display().to_string());
    let unreadable = |reason: String| CredentialError::Unreadable {
        what,
        path: shown.clone(),
        reason,
    };
    let mut f = std::fs::File::open(path).map_err(|e| unreadable(e.kind().to_string()))?;
    let meta = f.metadata().map_err(|e| unreadable(e.kind().to_string()))?;
    if !meta.is_file() {
        return Err(unreadable("not a regular file".to_owned()));
    }
    check_mode(&meta, what, &shown)?;
    let too_long = || unreadable(format!("it is longer than {limit} bytes"));
    if meta.len() > limit as u64 {
        return Err(too_long());
    }
    // One byte more than the limit, so that a file that grew is seen; never reallocated.
    let mut buf = Zeroizing::new(Vec::with_capacity(limit + 1));
    f.by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| unreadable(e.kind().to_string()))?;
    if buf.len() > limit {
        return Err(too_long());
    }
    let s = std::str::from_utf8(&buf).map_err(|_| unreadable("it is not UTF-8 text".to_owned()))?;
    Ok(Zeroizing::new(s.to_owned()))
}

/// Longest secret read from a file or a prompt (integration secrets, archive passwords).
pub const MAX_SECRET_BYTES: usize = 8192;

/// Removes one trailing line end.
pub(crate) fn chomp(s: &str) -> &str {
    let s = s.strip_suffix('\n').unwrap_or(s);
    s.strip_suffix('\r').unwrap_or(s)
}

/// A secret value from a file checked like a key file (owner only). One trailing line end is
/// removed; an empty value is refused. `what` names the file in the errors (`password file`).
pub fn read_secret_file(
    path: &Path,
    what: &'static str,
) -> Result<Zeroizing<String>, CredentialError> {
    // The value and one line end.
    let raw = read_owner_only(path, what, MAX_SECRET_BYTES + 2)?;
    let value = Zeroizing::new(chomp(&raw).to_owned());
    let unusable = |reason: String| CredentialError::Unreadable {
        what,
        path: crate::output::sanitize::sanitize(&path.display().to_string()),
        reason,
    };
    if value.is_empty() {
        return Err(unusable("it is empty".to_owned()));
    }
    if value.len() > MAX_SECRET_BYTES {
        return Err(unusable(format!(
            "it holds more than {MAX_SECRET_BYTES} bytes"
        )));
    }
    Ok(value)
}

#[cfg(unix)]
fn check_mode(
    meta: &std::fs::Metadata,
    what: &'static str,
    shown: &str,
) -> Result<(), CredentialError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(CredentialError::Permissions {
            what,
            path: shown.to_owned(),
            mode,
        });
    }
    let owner = meta.uid();
    let euid = rustix::process::geteuid().as_raw();
    if owner != euid {
        return Err(CredentialError::Owner {
            what,
            path: shown.to_owned(),
            owner,
            euid,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_mode(
    _meta: &std::fs::Metadata,
    what: &'static str,
    shown: &str,
) -> Result<(), CredentialError> {
    // Permissions cannot be checked portably here: refuse key files, accept the variable.
    Err(CredentialError::Unreadable {
        what,
        path: shown.to_owned(),
        reason: format!("key files are supported on Unix only; use {ENV_KEY}"),
    })
}

/// Credentials for an HTTP proxy. Never printed.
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
    /// Checks `user:password`: printable ASCII, a non-empty user, surrounding white space
    /// trimmed.
    pub fn parse(raw: &str) -> Result<Self, CredentialError> {
        let v = raw.trim();
        if v.len() > MAX_PROXY_CREDENTIALS || !v.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(CredentialError::ProxyCredentials);
        }
        let (user, password) = v.split_once(':').ok_or(CredentialError::ProxyCredentials)?;
        if user.is_empty() {
            return Err(CredentialError::ProxyCredentials);
        }
        Ok(Self {
            user: Zeroizing::new(user.to_owned()),
            password: Zeroizing::new(password.to_owned()),
        })
    }

    /// User name and password, for the proxy's `Proxy-Authorization` only.
    pub(crate) fn parts(&self) -> (&str, &str) {
        (&self.user, &self.password)
    }
}

/// Loads proxy credentials from [`ENV_PROXY_CREDENTIALS`] or the file named by
/// [`ENV_PROXY_CREDENTIALS_FILE`] (checked like a key file). `None` when neither is set.
pub fn load_proxy_credentials(
    var: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<ProxyCredentials>, CredentialError> {
    let file = var(ENV_PROXY_CREDENTIALS_FILE)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let inline = var(ENV_PROXY_CREDENTIALS)
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new);
    match (file, inline) {
        (Some(_), Some(_)) => Err(CredentialError::ProxyAmbiguous),
        (Some(path), None) => {
            let text = read_owner_only(&path, "proxy credentials file", MAX_KEY_BYTES + 64)?;
            ProxyCredentials::parse(&text).map(Some)
        }
        (None, Some(v)) => ProxyCredentials::parse(&v).map(Some),
        (None, None) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANARY: &str = "rshk_CANARY_unit_0123456789";

    #[test]
    fn debug_is_redacted() {
        let k = ApiKey::new(Zeroizing::new(CANARY.to_owned()));
        let s = format!("{k:?}");
        assert!(!s.contains("CANARY"));
    }

    #[test]
    fn rejects_header_breaking_keys() {
        for bad in ["", "  ", "a b", "a\r\nX-Evil: 1", "é"] {
            assert!(
                ApiKey::new(Zeroizing::new(bad.to_owned())).is_err(),
                "{bad:?}"
            );
        }
        let ok = ApiKey::new(Zeroizing::new(format!("  {CANARY}\n")));
        assert_eq!(
            ok.map(|k| k.expose().to_owned()).ok().as_deref(),
            Some(CANARY)
        );
    }

    #[test]
    fn sources() {
        let none = |_: &str| None;
        assert!(matches!(load(&none, None), Err(CredentialError::Missing)));
        let env = |k: &str| (k == ENV_KEY).then(|| CANARY.to_owned());
        assert!(load(&env, None).is_ok());
        let both = |k: &str| match k {
            ENV_KEY => Some(CANARY.to_owned()),
            ENV_KEY_FILE => Some("/nonexistent".to_owned()),
            _ => None,
        };
        assert!(matches!(load(&both, None), Err(CredentialError::Ambiguous)));
    }

    #[cfg(unix)]
    #[test]
    fn key_file_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir();
        let Ok(dir) = dir else { return };
        let p = dir.path().join("key");
        assert!(std::fs::write(&p, format!("{CANARY}\n")).is_ok());
        assert!(std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).is_ok());
        let none = |_: &str| None;
        let e = load(&none, Some(&p));
        assert!(matches!(
            e,
            Err(CredentialError::Permissions { mode: 0o644, .. })
        ));
        let msg = e.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(!msg.contains("CANARY"));
        assert!(std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).is_ok());
        let k = load(&none, Some(&p));
        assert_eq!(
            k.map(|k| k.expose().to_owned()).ok().as_deref(),
            Some(CANARY)
        );
    }
}
