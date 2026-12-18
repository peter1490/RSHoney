//! Identifiers and the name rules shared by every driver.
//!
//! Every string that ends up in a driver command line (object names, labels, image
//! references, paths) is validated against a strict allow-list here. Attacker-supplied data is
//! never one of them: identifiers are generated from [`rsh_base::Env`] randomness, and kinds
//! and descriptors come from operator configuration.

use std::fmt;

use rsh_base::{Env, random_array};
use serde::{Deserialize, Serialize};

use crate::error::TwinError;

/// Identifier of one twin instance: `twn` followed by 16 lower-case hexadecimal digits.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TwinId(String);

impl TwinId {
    /// A fresh identifier drawn from `env`.
    pub fn generate(env: &dyn Env) -> Self {
        let bytes: [u8; 8] = random_array(env);
        let mut s = String::with_capacity(19);
        s.push_str("twn");
        for b in bytes {
            s.push(hex_digit(b >> 4));
            s.push(hex_digit(b & 0x0f));
        }
        Self(s)
    }

    /// Parses an identifier produced by [`TwinId::generate`].
    pub fn parse(s: &str) -> Result<Self, TwinError> {
        let ok = s.len() == 19
            && s.starts_with("twn")
            && s.bytes()
                .skip(3)
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(TwinError::config(format!("invalid twin id {s:?}")))
        }
    }

    /// The identifier as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TwinId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for TwinId {
    type Error = TwinError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<TwinId> for String {
    fn from(value: TwinId) -> Self {
        value.0
    }
}

fn hex_digit(n: u8) -> char {
    match n {
        0..=9 => char::from(b'0' + n),
        _ => char::from(b'a' + (n - 10)),
    }
}

/// Kind of twin, the key of a warm pool: for example `nginx-1-27-alpine` or `iis10-win2019`.
///
/// One to 48 characters: lower-case ASCII letters, digits, `-`, `_` and `.`; starts with a
/// letter or digit.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TwinKind(String);

impl TwinKind {
    /// Validates and wraps a kind name.
    pub fn new(s: impl Into<String>) -> Result<Self, TwinError> {
        let s = s.into();
        if is_label(&s, 48) {
            Ok(Self(s))
        } else {
            Err(TwinError::config(format!("invalid twin kind {s:?}")))
        }
    }

    /// The kind as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TwinKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for TwinKind {
    type Error = TwinError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<TwinKind> for String {
    fn from(value: TwinKind) -> Self {
        value.0
    }
}

/// `[a-z0-9][a-z0-9._-]{0,max-1}`.
pub(crate) fn is_label(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.')
        })
}

/// A container image reference: `[registry[:port]/]path[:tag][@sha256:digest]`, restricted to
/// `[A-Za-z0-9._/:@-]`, at most 255 characters, not starting with `-`.
pub(crate) fn is_image_reference(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 255
        && b.first().is_some_and(|c| c.is_ascii_alphanumeric())
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b':' | b'@' | b'-')
        })
}

/// An absolute path made of `[A-Za-z0-9._/-]`, no `..` component, at most 1024 bytes.
pub(crate) fn is_safe_abs_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() <= 1024
        && b.first() == Some(&b'/')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
        && !s.split('/').any(|seg| seg == "..")
}

/// An environment-variable name: `[A-Za-z_][A-Za-z0-9_]{0,127}`.
pub(crate) fn is_env_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b.first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// A host name: labels of `[A-Za-z0-9-]` separated by dots, at most 253 characters.
pub(crate) fn is_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            let b = label.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b.first().is_some_and(|c| c.is_ascii_alphanumeric())
                && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn twin_ids_are_unique_and_parse() {
        let env = TestEnv::default();
        let a = TwinId::generate(&env);
        let b = TwinId::generate(&env);
        assert_ne!(a, b);
        assert_eq!(TwinId::parse(a.as_str()).ok(), Some(a.clone()));
        assert!(TwinId::parse("twn0123").is_err());
        assert!(TwinId::parse("twn0123456789abcdeZ").is_err());
        let json = serde_json::to_string(&a).unwrap_or_default();
        let back: Result<TwinId, _> = serde_json::from_str(&json);
        assert_eq!(back.ok(), Some(a));
    }

    #[test]
    fn kinds_are_restricted() {
        assert!(TwinKind::new("nginx-1.27_alpine").is_ok());
        for bad in ["", "Nginx", "-x", "a b", "a/b", "a;b", &"x".repeat(49)] {
            assert!(TwinKind::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn command_line_strings_are_restricted() {
        assert!(is_image_reference("nginx:alpine"));
        assert!(is_image_reference("registry.local:5000/ns/img@sha256:abcd"));
        assert!(!is_image_reference("-v"));
        assert!(!is_image_reference("img name"));
        assert!(is_safe_abs_path("/var/cache/nginx"));
        assert!(!is_safe_abs_path("var/cache"));
        assert!(!is_safe_abs_path("/a/../etc"));
        assert!(!is_safe_abs_path("/a,b"));
        assert!(is_env_name("NGINX_PORT"));
        assert!(!is_env_name("1X"));
        assert!(is_hostname("web-01.corp.example"));
        assert!(!is_hostname("web_01"));
    }
}
