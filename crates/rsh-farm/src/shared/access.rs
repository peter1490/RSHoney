//! The access mark of stored objects that hold a credential.
//!
//! An attacker's bytes kept as an object of their own (a raw request, a body, a statement) can
//! hold a password or a session token. The recorder's manifest has no field that says who may
//! read an artifact, so the mark is written in the artifact's label, and the event that names
//! the object says it too.
//!
//! What a reader of the objects has to do with it: serve a marked object in clear only to who
//! may read clear passwords (`credentials.cleartext`), and audit it as a reveal. The mark is a
//! lower bound: a secret nothing recognised as one is not marked, so an unmarked object is
//! still an attacker's bytes, never served raw.

use super::text::cap;

/// Written in the label of an artifact that holds, or may hold, a credential.
pub const CREDENTIAL_MARK: &str = "access=credential";

/// Most characters of a label.
const MAX_LABEL: usize = 256;

/// `name` without the mark: what an attacker names (a file, a table) cannot pass for it.
/// Every label made of such a name goes through here or through [`label`].
pub fn escaped(name: &str) -> String {
    name.replace(CREDENTIAL_MARK, "access%3Dcredential")
}

/// `name` as an artifact label of at most 256 characters, with the mark when the artifact
/// holds a credential. The mark is never cut off, and `name` cannot forge it.
pub fn label(name: &str, holds_credential: bool) -> String {
    let name = escaped(name);
    if !holds_credential {
        return cap(&name, MAX_LABEL);
    }
    let room = MAX_LABEL.saturating_sub(CREDENTIAL_MARK.len().saturating_add(1));
    format!("{};{CREDENTIAL_MARK}", cap(&name, room))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mark_survives_a_long_name() {
        assert_eq!(label("http-request", false), "http-request");
        assert_eq!(
            label("http-request", true),
            "http-request;access=credential"
        );
        let long = "a".repeat(1000);
        assert_eq!(label(&long, false).chars().count(), MAX_LABEL);
        let marked = label(&long, true);
        assert_eq!(marked.chars().count(), MAX_LABEL);
        assert!(marked.ends_with(CREDENTIAL_MARK));
    }

    #[test]
    fn a_name_cannot_forge_the_mark() {
        for name in ["x;access=credential", "access=credential"] {
            assert!(!label(name, false).contains(CREDENTIAL_MARK));
            assert!(!escaped(name).contains(CREDENTIAL_MARK));
            assert_eq!(label(name, true).matches(CREDENTIAL_MARK).count(), 1);
        }
    }
}
