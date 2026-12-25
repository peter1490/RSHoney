//! What spares rows from a delete: the references a delete reads when it runs, not when it was
//! sent.
//!
//! A delete that carries a [`Spare`] removes no row that the set of its scope names, and no row
//! that was protected after the mark it was given ([`crate::events::EventStore::add_protected`]).
//! So a delete that outlived its client, or reached the store late, still spares what a case
//! asked for in the meantime.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

/// Events that a case refers to, in the four ways an event can be named.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct References {
    /// Event identifiers.
    pub event_ids: BTreeSet<String>,
    /// Store keys of events that have no identifier (`h:…`).
    pub keys: BTreeSet<String>,
    /// Sessions.
    pub sessions: BTreeSet<String>,
    /// Digests of the files events are about.
    pub sha256: BTreeSet<String>,
}

/// One of the four ways a case names events ([`References`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefKind {
    /// Event identifiers.
    EventId,
    /// Store keys of events that have no identifier.
    Key,
    /// Sessions.
    Session,
    /// Digests of files.
    Sha256,
}

impl RefKind {
    /// The name the sets use.
    pub(crate) fn name(self) -> &'static str {
        match self {
            RefKind::EventId => "event_id",
            RefKind::Key => "key",
            RefKind::Session => "session",
            RefKind::Sha256 => "sha256",
        }
    }
}

/// The kinds of references, with the column of the events table each one names.
pub(crate) const REFERENCE_KINDS: [(&str, &str); 4] = [
    ("event_id", "event_id"),
    ("key", crate::events::columns::KEY_COLUMN),
    ("session", "rshoney_session_id"),
    ("sha256", "file_hash_sha256"),
];

impl References {
    /// The values of `kind` (one of [`REFERENCE_KINDS`]).
    pub(crate) fn of(&self, kind: &str) -> Option<&BTreeSet<String>> {
        match kind {
            "event_id" => Some(&self.event_ids),
            "key" => Some(&self.keys),
            "session" => Some(&self.sessions),
            "sha256" => Some(&self.sha256),
            _ => None,
        }
    }

    /// Whether nothing is named.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How many references.
    pub fn len(&self) -> usize {
        self.event_ids.len() + self.keys.len() + self.sessions.len() + self.sha256.len()
    }

    /// Adds every reference of `other`.
    pub fn extend(&mut self, other: References) {
        self.event_ids.extend(other.event_ids);
        self.keys.extend(other.keys);
        self.sessions.extend(other.sessions);
        self.sha256.extend(other.sha256);
    }

    /// Identifies the content: two equal digests are the same set.
    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        for (kind, _) in REFERENCE_KINDS {
            h.update(kind.as_bytes());
            h.update([0]);
            for value in self.of(kind).into_iter().flatten() {
                h.update(value.as_bytes());
                h.update([0]);
            }
        }
        h.finalize().into()
    }
}

/// Whose set of references a delete reads.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RefScope {
    /// What the cases refer to, for retention.
    Retention,
    /// The same, for a count: it never changes what a delete under way reads.
    Preview,
    /// What the cases on legal hold refer to, for one erasure request.
    Erasure(String),
}

impl RefScope {
    pub(crate) fn name(&self) -> String {
        match self {
            RefScope::Retention => "retention".to_owned(),
            RefScope::Preview => "preview".to_owned(),
            RefScope::Erasure(request) => format!("erasure:{request}"),
        }
    }
}

/// A point in the order of protections ([`crate::events::EventStore::reference_mark`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct RefMark(pub u64);

/// A set of references being written in parts
/// ([`crate::events::EventStore::open_references`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RefSet(pub u64);

/// What a delete spares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spare {
    /// The set that was written from what the cases refer to.
    pub scope: RefScope,
    /// Taken before the cases were read: what was protected after it is spared too.
    pub since: RefMark,
}
