//! Output formats. Each is a pure function from a [`CompiledFeed`](crate::CompiledFeed) and a
//! descriptor to bytes; nothing here does I/O.
//!
//! | Format | Function | Consumer |
//! |---|---|---|
//! | One entry per line | [`plain::render`] | Firewall and proxy external feeds |
//! | CSV | [`csv::render`] | Spreadsheets, ticket attachments, bulk imports |
//! | JSON lines | [`jsonl::render`] | Log pipelines, SIEM lookups |
//! | STIX 2.1 bundle | [`stix::render`] | CTI platforms, TAXII |
//! | MISP event | [`misp::render`] | MISP instances |
//!
//! Product-specific limits (line length, entry count, line ending, comment syntax) are
//! descriptor fields; no vendor's limits are built in.

pub mod csv;
pub mod jsonl;
pub mod misp;
pub mod plain;
pub mod stix;

use serde::{Deserialize, Serialize};

/// A descriptor or feed cannot be rendered.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    /// A descriptor field is invalid.
    #[error("invalid descriptor: {0}")]
    Descriptor(String),
}

/// Line terminator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEnding {
    /// `\n`.
    #[default]
    Lf,
    /// `\r\n`.
    CrLf,
}

impl LineEnding {
    /// The terminator bytes.
    pub fn as_str(self) -> &'static str {
        match self {
            LineEnding::Lf => "\n",
            LineEnding::CrLf => "\r\n",
        }
    }
}

/// An entry left out of a rendered output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    /// Canonical key of the entry.
    pub key: String,
    /// Why.
    pub reason: SkipReason,
}

/// Why an entry was left out of a rendered output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Longer than the descriptor's maximum line length (entries are never cut: a cut URL
    /// blocks something else).
    LineTooLong,
    /// Beyond the descriptor's entry limit (lowest priority first).
    EntryLimit,
    /// Contains characters the format cannot carry safely.
    UnsafeCharacters,
}

/// Rendered bytes plus what was left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rendered {
    /// The output.
    pub bytes: Vec<u8>,
    /// Entries written.
    pub written: usize,
    /// Entries left out, with the reason.
    pub skipped: Vec<Skipped>,
}

/// Keeps the `limit` highest-priority entries (see [`crate::compiler::priority_cmp`]) and
/// returns them in canonical order, with the rest as skipped.
pub(crate) fn apply_entry_limit<'a>(
    entries: Vec<&'a crate::FeedEntry>,
    limit: Option<usize>,
    skipped: &mut Vec<Skipped>,
) -> Vec<&'a crate::FeedEntry> {
    let Some(limit) = limit else { return entries };
    if entries.len() <= limit {
        return entries;
    }
    let mut by_priority = entries;
    by_priority.sort_by(|a, b| crate::compiler::priority_cmp(a, b));
    let rest = by_priority.split_off(limit);
    for e in rest {
        skipped.push(Skipped {
            key: e.key(),
            reason: SkipReason::EntryLimit,
        });
    }
    by_priority.sort_by(|a, b| a.indicator.canonical_cmp(&b.indicator));
    by_priority
}
