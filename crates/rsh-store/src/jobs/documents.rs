//! References to an erased network in the documents people write and the ones the platform
//! keeps for them: the free text of cases, case notes, approvals and the other analysts'
//! records, personas and profile versions, and the API's documents in the `settings` table (its
//! cases, reports and the files a report rendered).
//!
//! **What is rewritten** (with its history): the text fields of the typed rows, and, inside a
//! JSON document, the strings under a key that holds prose (`text`, `note`, `description`,
//! `title`, …). Everything else is **listed** in the request's report for a person to decide:
//! whatever a program may read (an identifier, an address standing alone as a value, a query, a
//! matcher, a match value, a detection rule or a rule draft with all its text), whatever a legal
//! hold or a seal keeps (a document a digest beside it covers: `change` beside `change_digest`),
//! and what cannot be rewritten (a rendered file, a soft-deleted row). The list names rows and
//! fields, never the address.
//!
//! Not looked at: the audit log (append-only and chained), events and pipeline rows of other
//! sources that mention the address (a command line, say), the other tables of the state store
//! (users, sensors, decoys, vulnerability packs, feeds, API keys, desired-state documents,
//! quarantine details, the requests to erase themselves), and files outside the state store
//! but those a document names. The keyed documents (table `actor_state`) have their own pass
//! ([`super::keyed`]).

use std::collections::BTreeSet;

use ipnet::IpNet;
use rsh_core::digest::Sha256Digest;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Jobs;
use super::erasure::PassPosition;
use super::notation::{MAX_JSON_DEPTH, names_network, redact_addresses, redact_opt, redact_string};
use crate::error::{StoreError, StoreResult};
use crate::objects::{ObjectKind, ObjectStoreExt};
use crate::state::model::{
    Actor, ActorLink, Approval, Campaign, Case, CaseItem, CaseItemKind, DecoyLink, Honeytoken,
    Indicator, Integration, Persona, ProfileVersion, SavedSearch, Setting, SuppressionRule,
    TokenTrip,
};
use crate::state::{Entity, RowCursor, RowFilter, RowQuery, StateStoreExt, Versioned};

/// Most places kept in a request's report (the total counts past it).
pub const MAX_LISTED: usize = 1_000;
/// Longest field path kept of a listed place, bytes: whole steps of it, the rest left out.
pub const MAX_LISTED_FIELD: usize = 256;
/// Most places of one row that are kept (the total counts past them).
const MAX_PLACES_PER_ROW: usize = 64;
/// Most rendered files of one document that are read.
const MAX_FILES_PER_ROW: usize = 64;
/// Largest rendered file read to see whether it names the network.
const MAX_FILE_BYTES: u64 = 16 << 20;

/// The keys of a JSON document whose strings are prose: rewritten (unless a program reads the
/// whole part they are in).
const PROSE_KEYS: [&str; 24] = [
    "advice",
    "caption",
    "close_comment",
    "comment",
    "comments",
    "decision_comment",
    "description",
    "detail",
    "error",
    "explanation",
    "justification",
    "last_error",
    "message",
    "note",
    "notes",
    "notice",
    "problem",
    "rationale",
    "reason",
    "resolution",
    "summary",
    "text",
    "title",
    "warning",
];
/// Keys under which every string is read by a program, prose keys included.
const PROGRAM_KEYS: [&str; 26] = [
    "absence",
    "compiled",
    "condition",
    "conditions",
    "contains",
    "eq",
    "expression",
    "filter",
    "in",
    "match",
    "matcher",
    "matchers",
    "ne",
    "not_in",
    "pattern",
    "prefix",
    "q",
    "query",
    "regex",
    "sequence",
    "suffix",
    "threshold",
    "value",
    "value_hex",
    "values",
    "when",
];
/// An object holding one of these (as an object or a list) is a detection rule: a program reads
/// the whole of it, so none of it is rewritten.
const RULE_KEYS: [&str; 5] = ["absence", "conditions", "sequence", "threshold", "when"];

/// Why a place that names the network was not rewritten.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListedWhy {
    /// A program reads it, or may (an identifier, an address as a value, a query, a matcher,
    /// a rule, a string under a key that does not hold prose).
    Value,
    /// It belongs to a case under legal hold.
    LegalHold,
    /// A digest seals it.
    Sealed,
    /// The row is deleted and not yet purged.
    Deleted,
    /// A rendered file the document refers to names the network.
    RenderedFile,
    /// A rendered file the document refers to was not read (missing, too large, binary, or
    /// past the files read of one document).
    FileNotRead,
}

/// One place that names an erased address and was left as it is.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ListedReference {
    /// Table of the row.
    pub table: String,
    /// The row.
    pub id: String,
    /// The field, or a JSON pointer inside it (addresses in keys replaced).
    pub field: String,
    /// Why it was not rewritten.
    pub why: ListedWhy,
}

/// `path` with at most [`MAX_LISTED_FIELD`] bytes: whole steps of it from the start, then
/// `…` for what was left out. A step is never cut, so none reads as an address it was not.
pub(super) fn short_path(path: &str) -> String {
    if path.len() <= MAX_LISTED_FIELD {
        return path.to_owned();
    }
    let mut out = String::new();
    for step in path.split('/') {
        let next = out.len() + step.len() + usize::from(!out.is_empty());
        if next > MAX_LISTED_FIELD - "/…".len() {
            break;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(step);
    }
    if !out.is_empty() {
        out.push('/');
    }
    out.push('…');
    out
}

/// The places left for a person: the first [`MAX_LISTED`] found, and how many there are.
#[derive(Debug, Default)]
pub(super) struct Listing {
    places: BTreeSet<ListedReference>,
    total: u64,
}

impl Listing {
    /// What the report of an unfinished request's earlier runs holds.
    pub(super) fn of(report: &Value) -> Self {
        let places: BTreeSet<ListedReference> = report
            .get("documents_listed")
            .and_then(|v| Deserialize::deserialize(v).ok())
            .unwrap_or_default();
        let total = report
            .get("documents_listed_total")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .max(places.len() as u64);
        Self { places, total }
    }

    /// One more place; one that is kept already counts once.
    pub(super) fn add(&mut self, place: ListedReference) {
        if self.places.contains(&place) {
            return;
        }
        self.total = self.total.saturating_add(1);
        if self.places.len() < MAX_LISTED {
            self.places.insert(place);
        }
    }

    /// `n` more places that are only counted.
    pub(super) fn count(&mut self, n: u64) {
        self.total = self.total.saturating_add(n);
    }

    pub(super) fn total(&self) -> u64 {
        self.total
    }

    pub(super) fn into_places(self) -> Vec<ListedReference> {
        self.places.into_iter().collect()
    }
}

/// What a part of a JSON document is, as far as rewriting goes.
#[derive(Clone, Copy, Debug, Default)]
struct Part {
    /// A program reads it.
    program: bool,
    /// A digest covers it.
    sealed: bool,
}

/// What one row names. Only the first places are kept; the rest are counted.
#[derive(Debug, Default)]
pub(super) struct Found {
    /// Free text that was rewritten, by place.
    rewritten: Vec<String>,
    /// Rewritten places past those kept.
    rewritten_over: u64,
    /// Places that are not rewritten, and why.
    pub(super) listed: Vec<(String, ListedWhy)>,
    /// Places not rewritten past those kept.
    pub(super) listed_over: u64,
}

impl Found {
    fn changed(&mut self, place: &str) {
        if self.rewritten.len() < MAX_PLACES_PER_ROW {
            self.rewritten.push(short_path(place));
        } else {
            self.rewritten_over += 1;
        }
    }

    fn left(&mut self, place: &str, why: ListedWhy) {
        if self.listed.len() < MAX_PLACES_PER_ROW {
            self.listed.push((short_path(place), why));
        } else {
            self.listed_over += 1;
        }
    }

    /// Free text.
    fn text(&mut self, field: &str, s: &mut String, net: &IpNet) {
        if redact_string(s, net) {
            self.changed(field);
        }
    }

    fn optional(&mut self, field: &str, s: &mut Option<String>, net: &IpNet) {
        if redact_opt(s, net) {
            self.changed(field);
        }
    }

    /// A value a program reads.
    fn value(&mut self, field: &str, s: &str, net: &IpNet) {
        if names_network(net, s) || redact_addresses(s, net).is_some() {
            self.left(field, ListedWhy::Value);
        }
    }

    /// A JSON document: its prose is rewritten, the rest listed.
    fn document(&mut self, field: &str, v: &mut Value, net: &IpNet) {
        let mut pointer = field.to_owned();
        self.walk(v, net, &mut pointer, None, Part::default(), 0);
    }

    /// A JSON document a program reads: everything is listed.
    pub(super) fn program(&mut self, field: &str, v: &Value, net: &IpNet) {
        let mut pointer = field.to_owned();
        let mut copy = v.clone();
        let part = Part {
            program: true,
            sealed: false,
        };
        self.walk(&mut copy, net, &mut pointer, None, part, 0);
    }

    fn walk(
        &mut self,
        v: &mut Value,
        net: &IpNet,
        pointer: &mut String,
        key: Option<&str>,
        part: Part,
        depth: usize,
    ) {
        let why = if part.sealed {
            ListedWhy::Sealed
        } else {
            ListedWhy::Value
        };
        if depth > MAX_JSON_DEPTH {
            // Not read further: somebody has to look.
            self.left(pointer, why);
            return;
        }
        match v {
            Value::String(s) => {
                let Some(redacted) = redact_addresses(s, net) else {
                    if names_network(net, s) {
                        self.left(pointer, why);
                    }
                    return;
                };
                let prose =
                    !part.program && !part.sealed && key.is_some_and(|k| PROSE_KEYS.contains(&k));
                if prose {
                    *s = redacted;
                    self.changed(pointer);
                } else {
                    self.left(pointer, why);
                }
            }
            Value::Array(items) => {
                for (i, item) in items.iter_mut().enumerate() {
                    let end = pointer.len();
                    pointer.push('/');
                    pointer.push_str(&i.to_string());
                    self.walk(item, net, pointer, key, part, depth + 1);
                    pointer.truncate(end);
                }
            }
            Value::Object(object) => {
                let rule = RULE_KEYS.iter().any(|k| {
                    object
                        .get(*k)
                        .is_some_and(|v| v.is_object() || v.is_array())
                });
                // What another field of the object is the digest of.
                let sealed: Vec<String> = object
                    .keys()
                    .filter(|k| {
                        object.contains_key(&format!("{k}_digest"))
                            || object.contains_key(&format!("{k}_sha256"))
                    })
                    .cloned()
                    .collect();
                for (k, item) in object.iter_mut() {
                    let shown = redact_addresses(k, net);
                    let end = pointer.len();
                    pointer.push('/');
                    pointer.push_str(
                        &shown
                            .as_deref()
                            .unwrap_or(k)
                            .replace('~', "~0")
                            .replace('/', "~1"),
                    );
                    if shown.is_some() {
                        // A key is how the value is found: it is not renamed.
                        self.left(pointer, why);
                    }
                    let part = Part {
                        program: part.program || rule || PROGRAM_KEYS.contains(&k.as_str()),
                        sealed: part.sealed || sealed.contains(k),
                    };
                    self.walk(item, net, pointer, Some(k), part, depth + 1);
                    pointer.truncate(end);
                }
            }
            _ => {}
        }
    }
}

/// What the cases under legal hold keep from being rewritten.
#[derive(Debug, Default)]
pub(super) struct Holds {
    /// Identifiers of the held cases, as their typed and plain forms.
    cases: BTreeSet<String>,
}

impl Holds {
    pub(super) fn new<'a>(
        cases: impl IntoIterator<Item = &'a rsh_core::ids::Id<rsh_core::ids::kind::Case>>,
    ) -> Self {
        Self {
            cases: cases
                .into_iter()
                .flat_map(|c| [c.to_string(), c.uuid().to_string()])
                .collect(),
        }
    }

    /// Whether a key or a subject (`api/case/<id>`, `case:<id>`) names a held case.
    fn named_by(&self, s: &str) -> bool {
        s.split(['/', ':']).any(|part| self.cases.contains(part))
    }

    /// Whether `v` refers to a held case.
    fn named_in(&self, v: &Value, depth: usize) -> bool {
        if self.cases.is_empty() || depth > MAX_JSON_DEPTH {
            return false;
        }
        match v {
            Value::String(s) => self.cases.contains(s),
            Value::Array(a) => a.iter().any(|x| self.named_in(x, depth + 1)),
            Value::Object(o) => o.values().any(|x| self.named_in(x, depth + 1)),
            _ => false,
        }
    }
}

/// A row that holds text people wrote or documents.
trait Document: Entity + Clone {
    /// Rewrites the free text of the row, and says where it names the network.
    fn redact(&mut self, net: &IpNet) -> Found;

    /// Why the row is not rewritten at all.
    fn kept_whole(&self, _holds: &Holds) -> Option<ListedWhy> {
        None
    }

    /// The document whose references to rendered files are followed.
    fn files_in(&self) -> Option<&Value> {
        None
    }
}

impl Document for Case {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.text("title", &mut self.title, net);
        f.optional("summary", &mut self.summary, net);
        f
    }

    fn kept_whole(&self, _: &Holds) -> Option<ListedWhy> {
        self.legal_hold.then_some(ListedWhy::LegalHold)
    }
}

impl Document for CaseItem {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.optional("note", &mut self.note, net);
        if matches!(
            self.item_kind,
            CaseItemKind::Actor | CaseItemKind::Indicator | CaseItemKind::Note
        ) {
            f.value("item_ref", &self.item_ref, net);
        }
        f
    }

    fn kept_whole(&self, holds: &Holds) -> Option<ListedWhy> {
        if holds.cases.contains(&self.case_id.to_string()) {
            Some(ListedWhy::LegalHold)
        } else {
            self.sha256.is_some().then_some(ListedWhy::Sealed)
        }
    }
}

impl Document for Approval {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.text("reason", &mut self.reason, net);
        f.value("subject", &self.subject, net);
        f.document("payload", &mut self.payload, net);
        f
    }

    /// An approval about a case under legal hold is part of what the hold keeps.
    fn kept_whole(&self, holds: &Holds) -> Option<ListedWhy> {
        (holds.named_by(&self.subject) || holds.named_in(&self.payload, 0))
            .then_some(ListedWhy::LegalHold)
    }
}

impl Document for Actor {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.text("label", &mut self.label, net);
        f.optional("summary", &mut self.summary, net);
        for tag in &self.tags {
            f.value("tags", tag, net);
        }
        f
    }
}

impl Document for Campaign {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        // Unique: two names could become one.
        f.value("name", &self.name, net);
        f.optional("summary", &mut self.summary, net);
        for tag in &self.tags {
            f.value("tags", tag, net);
        }
        f
    }
}

impl Document for DecoyLink {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.optional("note", &mut self.note, net);
        f
    }
}

impl Document for Honeytoken {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.text("label", &mut self.label, net);
        f.optional("placement", &mut self.placement, net);
        f
    }
}

impl Document for SuppressionRule {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.text("name", &mut self.name, net);
        f.text("reason", &mut self.reason, net);
        f.program("matcher", &self.matcher, net);
        f
    }
}

impl Document for SavedSearch {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        // Unique for its owner.
        f.value("name", &self.name, net);
        f.program("query", &self.query, net);
        f
    }
}

impl Document for Indicator {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.value("value", &self.value, net);
        f
    }
}

impl Document for Integration {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.program("config", &self.config, net);
        f
    }
}

impl Document for ActorLink {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.value("target", &self.target, net);
        f.document("evidence", &mut self.evidence, net);
        f
    }
}

impl Document for TokenTrip {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.document("detail", &mut self.detail, net);
        f
    }
}

impl Document for Persona {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        // Unique: two names could become one.
        f.value("name", &self.name, net);
        f.optional("description", &mut self.description, net);
        f.program("descriptor", &self.descriptor, net);
        f
    }
}

impl Document for ProfileVersion {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.value("profile", &self.profile, net);
        f.value("version", &self.version, net);
        f.optional("verified_against", &mut self.verified_against, net);
        f.optional("notes", &mut self.notes, net);
        f
    }
}

impl Document for Setting {
    fn redact(&mut self, net: &IpNet) -> Found {
        let mut f = Found::default();
        f.value("key", &self.key, net);
        f.document("value", &mut self.value, net);
        f
    }

    fn kept_whole(&self, holds: &Holds) -> Option<ListedWhy> {
        // The API keys a document `api/<collection>/<id>`.
        (holds.named_by(&self.key) || holds.named_in(&self.value, 0))
            .then_some(ListedWhy::LegalHold)
    }

    fn files_in(&self) -> Option<&Value> {
        Some(&self.value)
    }
}

/// The tables of the document pass, in order: the key of each one's position.
pub(super) const DOCUMENT_TABLES: [&str; 16] = [
    "cases",
    "case_items",
    "approvals",
    "actors",
    "campaigns",
    "decoy_links",
    "honeytokens",
    "suppression_rules",
    "saved_searches",
    "published_indicators",
    "integrations",
    "actor_links",
    "honeytoken_trips",
    "personas",
    "profile_versions",
    "settings",
];

/// What the document pass did in one run.
#[derive(Debug, Default)]
pub(super) struct DocumentErasure {
    pub rewritten: u64,
    pub history: u64,
    pub more: bool,
}

/// A file a document refers to: its digest, and whether it is text.
struct FileRef {
    pointer: String,
    sha256: Sha256Digest,
    text: bool,
}

/// The objects of the form `{ "sha256": …, "media_type": … }` inside a document, at most
/// [`MAX_FILES_PER_ROW`]; returns whether there are more, or parts too deep to look in.
/// Addresses of `net` in the keys on the way are replaced in the places.
fn file_refs(
    v: &Value,
    net: &IpNet,
    pointer: &mut String,
    depth: usize,
    out: &mut Vec<FileRef>,
) -> bool {
    if depth > MAX_JSON_DEPTH {
        return true;
    }
    let mut more = false;
    match v {
        Value::Object(o) => {
            if let (Some(Value::String(sha)), Some(Value::String(media))) =
                (o.get("sha256"), o.get("media_type"))
                && let Ok(sha256) = Sha256Digest::parse(sha)
            {
                if out.len() >= MAX_FILES_PER_ROW {
                    return true;
                }
                let media = media.to_ascii_lowercase();
                let text = media.starts_with("text/")
                    || ["json", "xml", "csv", "html", "markdown", "yaml"]
                        .iter()
                        .any(|t| media.contains(t));
                out.push(FileRef {
                    pointer: short_path(pointer),
                    sha256,
                    text,
                });
            }
            for (k, item) in o {
                let end = pointer.len();
                pointer.push('/');
                let shown = redact_addresses(k, net);
                let k = shown.as_deref().unwrap_or(k);
                pointer.push_str(&k.replace('~', "~0").replace('/', "~1"));
                more |= file_refs(item, net, pointer, depth + 1, out);
                pointer.truncate(end);
            }
        }
        Value::Array(a) => {
            for (i, item) in a.iter().enumerate() {
                let end = pointer.len();
                pointer.push('/');
                pointer.push_str(&i.to_string());
                more |= file_refs(item, net, pointer, depth + 1, out);
                pointer.truncate(end);
            }
        }
        _ => {}
    }
    more
}

impl Jobs<'_> {
    /// Rewrites or lists what the documents of the state store say about `net`, going on from
    /// `positions` and examining about `bound` rows of each table.
    pub(super) async fn erase_documents(
        &self,
        net: &IpNet,
        holds: &Holds,
        request: &str,
        positions: &mut std::collections::BTreeMap<String, PassPosition>,
        (bound, listing): (usize, &mut Listing),
    ) -> StoreResult<DocumentErasure> {
        let mut out = DocumentErasure::default();
        for table in DOCUMENT_TABLES {
            let at = positions.entry(table.to_owned()).or_default();
            // Past the one probe: the table is done.
            if at.probe > 0 {
                continue;
            }
            let pass = (net, holds, request, at, bound, &mut out, &mut *listing);
            match table {
                "cases" => self.document_table::<Case>(pass).await?,
                "case_items" => self.document_table::<CaseItem>(pass).await?,
                "approvals" => self.document_table::<Approval>(pass).await?,
                "actors" => self.document_table::<Actor>(pass).await?,
                "campaigns" => self.document_table::<Campaign>(pass).await?,
                "decoy_links" => self.document_table::<DecoyLink>(pass).await?,
                "honeytokens" => self.document_table::<Honeytoken>(pass).await?,
                "suppression_rules" => self.document_table::<SuppressionRule>(pass).await?,
                "saved_searches" => self.document_table::<SavedSearch>(pass).await?,
                "published_indicators" => self.document_table::<Indicator>(pass).await?,
                "integrations" => self.document_table::<Integration>(pass).await?,
                "actor_links" => self.document_table::<ActorLink>(pass).await?,
                "honeytoken_trips" => self.document_table::<TokenTrip>(pass).await?,
                "personas" => self.document_table::<Persona>(pass).await?,
                "profile_versions" => self.document_table::<ProfileVersion>(pass).await?,
                "settings" => {
                    self.document_table::<Setting>(pass).await?;
                }
                _ => {}
            }
        }
        Ok(out)
    }

    async fn document_table<E: Document>(
        &self,
        (net, holds, request, at, bound, out, listing): (
            &IpNet,
            &Holds,
            &str,
            &mut PassPosition,
            usize,
            &mut DocumentErasure,
            &mut Listing,
        ),
    ) -> StoreResult<()> {
        let page_size = self.state.limits().max_list_rows.clamp(1, 200);
        let mut listed = 0usize;
        while at.probe == 0 {
            if listed >= bound {
                out.more = true;
                break;
            }
            let mut q = RowQuery::new(page_size);
            q.filter = RowFilter::All;
            q.include_deleted = true;
            q.after = at.after.map(|id| RowCursor {
                values: Vec::new(),
                id,
            });
            let page = self.state.query_records::<E>(&q).await?;
            for v in page.items {
                listed = listed.saturating_add(1);
                self.document_row(v, net, holds, request, (&mut *out, &mut *listing))
                    .await?;
            }
            match page.next {
                Some(next) => at.after = Some(next.id),
                None => {
                    *at = PassPosition {
                        probe: 1,
                        after: None,
                    }
                }
            }
        }
        Ok(())
    }

    async fn document_row<E: Document>(
        &self,
        row: Versioned<E>,
        net: &IpNet,
        holds: &Holds,
        request: &str,
        (out, listing): (&mut DocumentErasure, &mut Listing),
    ) -> StoreResult<()> {
        let id = row.record.id().to_string();
        let mut add = |field: String, why: ListedWhy| {
            listing.add(ListedReference {
                table: E::TABLE.name.to_owned(),
                id: id.clone(),
                field,
                why,
            });
        };
        let mut copy = row.record.clone();
        let found = copy.redact(net);
        if let Some(why) = row.record.kept_whole(holds) {
            let listed = found.listed.into_iter().map(|(place, _)| place);
            for place in found.rewritten.into_iter().chain(listed) {
                add(place, why);
            }
            self.document_files(row.record.files_in(), net, &mut add)
                .await?;
            listing.count(found.rewritten_over + found.listed_over);
            return Ok(());
        }
        for (place, why) in found.listed {
            add(place, why);
        }
        let mut over = found.listed_over;
        if row.meta.deleted_at.is_some() {
            for place in found.rewritten {
                add(place, ListedWhy::Deleted);
            }
            over += found.rewritten_over;
        }
        self.document_files(row.record.files_in(), net, &mut add)
            .await?;
        listing.count(over);
        let redact = |e: &mut E, net: &IpNet| !e.redact(net).rewritten.is_empty();
        let (changed, history) = self.rewrite_row(row, net, request, &redact).await?;
        out.rewritten += u64::from(changed);
        out.history += history;
        Ok(())
    }

    /// Lists the rendered files a document refers to that name `net`, or that cannot be read.
    async fn document_files(
        &self,
        value: Option<&Value>,
        net: &IpNet,
        add: &mut (impl FnMut(String, ListedWhy) + Send),
    ) -> StoreResult<()> {
        let Some(value) = value else {
            return Ok(());
        };
        let mut files = Vec::new();
        if file_refs(value, net, &mut "value".to_owned(), 0, &mut files) {
            add("value".to_owned(), ListedWhy::FileNotRead);
        }
        for file in files {
            match self.file_names(&file, net).await? {
                Some(false) => {}
                Some(true) => add(file.pointer, ListedWhy::RenderedFile),
                None => add(file.pointer, ListedWhy::FileNotRead),
            }
        }
        Ok(())
    }

    /// Whether the file names `net`; `None` when it was not read.
    async fn file_names(&self, file: &FileRef, net: &IpNet) -> StoreResult<Option<bool>> {
        let mut stores: Vec<&dyn ObjectStoreExt> = Vec::new();
        for kind in ObjectKind::ALL {
            stores.extend(self.objects.get(*kind));
        }
        for store in stores {
            let Some(info) = store.head(&file.sha256).await? else {
                continue;
            };
            if !file.text || info.size > MAX_FILE_BYTES {
                return Ok(None);
            }
            let bytes = store
                .get(&file.sha256)
                .await
                .map_err(|e| StoreError::Unavailable(format!("reading a referenced file: {e}")))?;
            return Ok(bytes.map(|b| redact_addresses(&String::from_utf8_lossy(&b), net).is_some()));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests;
