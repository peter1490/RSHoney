//! Secrets: never stored in configuration in clear, redacted in `Debug` and in logs.
//!
//! Configuration holds a [`SecretRef`] (a name); the clear value is obtained at runtime from a
//! [`SecretResolver`] implemented by the deployment (vault, KMS, environment, files). The value
//! lives in a [`SecretString`], which zeroes its memory on drop, has no `Display` and no
//! `Serialize`, and prints as `SecretString(<redacted>)`. A [`Redactor`] removes known secret
//! values from any text before it is logged or recorded.

use std::collections::BTreeMap;
use std::fmt;

use rsh_base::BoxFuture;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// The name of a secret, resolved at runtime. Safe to store and log.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretRef(pub String);

impl SecretRef {
    /// A reference by name.
    pub fn new(name: &str) -> Self {
        SecretRef(name.to_owned())
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A clear-text secret. Zeroed on drop; never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Wraps a value.
    pub fn new(value: String) -> Self {
        SecretString(value)
    }

    /// The clear value. Call only at the point of use (signing, a header value).
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether the value is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// A secret could not be resolved.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    /// No secret by that name.
    #[error("secret not found: {0}")]
    NotFound(SecretRef),
    /// The backend failed.
    #[error("secret backend error: {0}")]
    Backend(String),
}

/// Resolves secret references. Implemented by the deployment.
pub trait SecretResolver: Send + Sync + 'static {
    /// The clear value of `reference`.
    fn resolve<'a>(
        &'a self,
        reference: &'a SecretRef,
    ) -> BoxFuture<'a, Result<SecretString, SecretError>>;
}

/// An in-memory resolver, for tests and for deployments that inject secrets at start-up.
#[derive(Default)]
pub struct MapSecretResolver {
    values: BTreeMap<String, SecretString>,
}

impl fmt::Debug for MapSecretResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MapSecretResolver")
            .field("names", &self.values.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl MapSecretResolver {
    /// An empty resolver.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a secret.
    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.values
            .insert(name.to_owned(), SecretString::new(value.to_owned()));
        self
    }
}

impl SecretResolver for MapSecretResolver {
    fn resolve<'a>(
        &'a self,
        reference: &'a SecretRef,
    ) -> BoxFuture<'a, Result<SecretString, SecretError>> {
        let r = self
            .values
            .get(&reference.0)
            .cloned()
            .ok_or_else(|| SecretError::NotFound(reference.clone()));
        Box::pin(async move { r })
    }
}

/// Replaces known secret values in text with `[REDACTED]`.
#[derive(Clone, Default)]
pub struct Redactor {
    values: Vec<SecretString>,
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Redactor({} values)", self.values.len())
    }
}

impl Redactor {
    /// A redactor with no values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a value to remove. Values shorter than 4 bytes are ignored (they would
    /// redact ordinary text).
    pub fn add(&mut self, secret: &SecretString) {
        if secret.expose().len() >= 4 && !self.values.contains(secret) {
            self.values.push(secret.clone());
            // Longest first, so a secret containing another is removed whole.
            self.values
                .sort_by_key(|v| std::cmp::Reverse(v.expose().len()));
        }
    }

    /// `text` with every registered value replaced.
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for v in &self.values {
            if out.contains(v.expose()) {
                out = out.replace(v.expose(), "[REDACTED]");
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_value() {
        let s = SecretString::new("hunter2-token".into());
        assert_eq!(format!("{s:?}"), "SecretString(<redacted>)");
        let r = MapSecretResolver::new().with("siem", "hunter2-token");
        assert!(!format!("{r:?}").contains("hunter2"));
    }

    #[tokio::test]
    async fn resolves_and_redacts() {
        let r = MapSecretResolver::new().with("siem", "hunter2-token");
        let s = r.resolve(&SecretRef::new("siem")).await.unwrap();
        assert_eq!(s.expose(), "hunter2-token");
        assert!(r.resolve(&SecretRef::new("nope")).await.is_err());
        let mut red = Redactor::new();
        red.add(&s);
        assert_eq!(
            red.redact("error: 401 for token hunter2-token"),
            "error: 401 for token [REDACTED]"
        );
    }
}
