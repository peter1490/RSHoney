//! Differences between two compilations of the same feed.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::compiler::{CompiledFeed, FeedEntry};

/// One entry present in both compilations with different properties.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EntryChange {
    /// Canonical key.
    pub key: String,
    /// Names of the fields that differ, in declaration order.
    pub fields: Vec<&'static str>,
    /// Previous entry.
    pub before: FeedEntry,
    /// New entry.
    pub after: FeedEntry,
}

/// Additions, removals and changes, each in canonical order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FeedDiff {
    /// Entries only in the new compilation.
    pub added: Vec<FeedEntry>,
    /// Entries only in the previous compilation.
    pub removed: Vec<FeedEntry>,
    /// Entries in both with different properties.
    pub changed: Vec<EntryChange>,
}

impl FeedDiff {
    /// Whether the two compilations publish the same entries with the same properties.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }

    /// A line-oriented summary: `+ key`, `- key`, `~ key field,field`.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for e in &self.added {
            out.push_str("+ ");
            out.push_str(&crate::escape::visible(&e.key(), 4096));
            out.push('\n');
        }
        for e in &self.removed {
            out.push_str("- ");
            out.push_str(&crate::escape::visible(&e.key(), 4096));
            out.push('\n');
        }
        for c in &self.changed {
            out.push_str("~ ");
            out.push_str(&crate::escape::visible(&c.key, 4096));
            out.push(' ');
            out.push_str(&c.fields.join(","));
            out.push('\n');
        }
        out
    }
}

fn changed_fields(a: &FeedEntry, b: &FeedEntry) -> Vec<&'static str> {
    let mut f = Vec::new();
    if a.confidence != b.confidence {
        f.push("confidence");
    }
    if a.first_seen != b.first_seen {
        f.push("first_seen");
    }
    if a.last_seen != b.last_seen {
        f.push("last_seen");
    }
    if a.expires != b.expires {
        f.push("expires");
    }
    if a.source_class != b.source_class {
        f.push("source_class");
    }
    if a.max_stage != b.max_stage {
        f.push("max_stage");
    }
    if a.honey_credential != b.honey_credential {
        f.push("honey_credential");
    }
    if a.tags != b.tags {
        f.push("tags");
    }
    if a.vulns != b.vulns {
        f.push("vulns");
    }
    if a.sessions != b.sessions {
        f.push("sessions");
    }
    if a.session_count != b.session_count {
        f.push("session_count");
    }
    if a.aggregated_addresses != b.aggregated_addresses {
        f.push("aggregated_addresses");
    }
    f
}

/// Compares two compilations entry by entry, keyed by canonical value.
pub fn diff(previous: &CompiledFeed, next: &CompiledFeed) -> FeedDiff {
    let prev: BTreeMap<String, &FeedEntry> =
        previous.entries.iter().map(|e| (e.key(), e)).collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut out = FeedDiff::default();
    for e in &next.entries {
        let key = e.key();
        match prev.get(&key) {
            None => out.added.push(e.clone()),
            Some(before) => {
                let fields = changed_fields(before, e);
                if !fields.is_empty() {
                    out.changed.push(EntryChange {
                        key: key.clone(),
                        fields,
                        before: (*before).clone(),
                        after: e.clone(),
                    });
                }
            }
        }
        seen.insert(key);
    }
    for e in &previous.entries {
        if !seen.contains(&e.key()) {
            out.removed.push(e.clone());
        }
    }
    out.added
        .sort_by(|a, b| a.indicator.canonical_cmp(&b.indicator));
    out.removed
        .sort_by(|a, b| a.indicator.canonical_cmp(&b.indicator));
    out.changed
        .sort_by(|a, b| a.after.indicator.canonical_cmp(&b.after.indicator));
    out
}
