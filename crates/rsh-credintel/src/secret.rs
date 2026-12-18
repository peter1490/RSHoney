//! Wrapper types for clear-text secrets and key material.
//!
//! Every clear secret that passes through this crate lives in a [`SecretBytes`] or a
//! [`KeyMaterial`]: both are zeroised when dropped, both print as `<redacted>` in `Debug`
//! and `Display`, and neither implements `Serialize`, so a clear secret cannot end up in a
//! log line, an error message, an emitted event or a serialised record by accident.

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

/// Clear-text secret bytes (an attempted password, a crackable line, a hash sent as such).
///
/// Zeroised on drop. `Debug` and `Display` are redacted. Deliberately not `Clone` and not
/// `Serialize`: copies of clear secrets are made only where the crate decides to.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Takes ownership of `bytes`; they are zeroised when this value is dropped.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Copies `bytes` into a new secret.
    pub fn copy_from(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }

    /// Takes ownership of a clear-text string without copying it.
    pub fn from_string(s: String) -> Self {
        Self::new(s.into_bytes())
    }

    /// The clear bytes. Callers must not copy them into a type that is logged or serialised.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The clear bytes as UTF-8, if they are valid UTF-8.
    pub fn expose_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A deliberate copy, for the few places that need two owners (for example a test double).
    pub fn duplicate(&self) -> Self {
        Self::copy_from(&self.0)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl PartialEq for SecretBytes {
    /// Constant-time comparison.
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Eq for SecretBytes {}

/// 256-bit key material (an encryption key or a hashing pepper). Zeroised on drop, redacted
/// in `Debug`.
#[derive(Clone)]
pub struct KeyMaterial(Zeroizing<[u8; 32]>);

impl KeyMaterial {
    /// Wraps 32 bytes of key material.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Fresh random key material from `env`.
    pub fn generate(env: &dyn rsh_base::Env) -> Self {
        let mut k = Zeroizing::new([0u8; 32]);
        env.fill_random(k.as_mut_slice());
        Self(k)
    }

    /// The raw key bytes.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyMaterial(<redacted>)")
    }
}

/// Constant-time equality of two byte strings (length is not hidden).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

/// Zeroises a string in place (used on clear secrets taken out of foreign types).
pub(crate) fn wipe_string(s: &mut String) {
    s.zeroize();
}

/// Zeroises a byte vector in place.
pub(crate) fn wipe_vec(v: &mut Vec<u8>) {
    v.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_are_redacted() {
        let s = SecretBytes::copy_from(b"Hunter2!");
        assert_eq!(format!("{s:?}"), "SecretBytes(<redacted>)");
        assert_eq!(format!("{s}"), "<redacted>");
        let k = KeyMaterial::new([7u8; 32]);
        assert!(!format!("{k:?}").contains('7'));
    }

    #[test]
    fn equality_is_by_content() {
        assert_eq!(SecretBytes::copy_from(b"a"), SecretBytes::copy_from(b"a"));
        assert_ne!(SecretBytes::copy_from(b"a"), SecretBytes::copy_from(b"b"));
        assert_ne!(SecretBytes::copy_from(b"a"), SecretBytes::copy_from(b"ab"));
    }
}
