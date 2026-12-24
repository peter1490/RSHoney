//! Retention and privacy jobs (docs/06 §8): plain async functions a scheduler calls. Each
//! returns a report, writes an audit record, and is safe to re-run (a second run finds nothing
//! left to do, or redoes idempotent work).
//!
//! # The deletion rule
//!
//! No store deletes by itself: no rule of the events store or of a bucket removes data for its
//! age (they move it between tiers, and a bucket drops staging objects, aborted uploads and
//! old versions). One pass deletes, by statements it sends in small steps.
//!
//! **A step deletes only what is older than the period of its class and what no case that is
//! open, on legal hold or inside its legal period refers to, by any link.**
//!
//! 1. One place says what a case refers to: its items (events, sessions, files, alerts, and
//!    token trips through their evidence) and the alerts that name it, on their row or their
//!    details, with every session of all those alerts ([`Jobs::alert_sessions`]).
//! 2. A delete of events reads those references when it runs, not when it was sent
//!    ([`crate::events::Spare`]), and spares what was protected since it read the cases.
//! 3. A step holds the rules lock: it reads the cases, sends one delete and waits until no
//!    delete is under way ([`crate::events::EventStore::pending_deletes`]), stopping it if it
//!    must. A stopped delete is under way as long as the work it had started runs. Protection
//!    takes the same lock, waits in the same way for every delete, and only then records: from
//!    the moment it answers, nothing it protects is deleted, or it answers an error.
//! 4. Data is released (a shorter period, the end of a legal period, a lifted hold) only once
//!    the new state is stored, and then by a later pass, never by the call. A period shorter
//!    than the last pass had is counted first ([`Jobs::expiry_preview`]).
//!
//! An erasure request is not deletion by age: a legal hold alone stops it. This module does
//! 1 and 2; the caller does the lock, the waiting and the counting.
//!
//! | Job | What |
//! |---|---|
//! | [`Jobs::expire_credentials`] | deletes `rshoney.credential` events, per-secret roll-ups and `credential_records` rows older than `credentials_days`; user-name aggregates stay |
//! | [`Jobs::downsample`] | rebuilds roll-ups of settled days, deletes raw events past `events_total_days` (and internal-decoy events past `internal_events_days`), prunes roll-ups past their retention |
//! | [`Jobs::expire_captures`] | deletes captures older than `captures_days` unless flagged, on legal hold, referred to by a case or above low severity |
//! | [`Jobs::expiry_preview`] | counts what the three jobs above would delete now |
//! | [`Jobs::protect_case`] | protects what a case refers to from the deletes under way |
//! | [`Jobs::erase_source`] | executes an [`ErasureRequest`]: events, source roll-ups, objects, honeytoken trips, the pipeline and intake rows (sessions, visits, findings, source links, cluster memberships, credential records, enrichment updates) of an address block, except case evidence under legal hold; rewrites alert rows, alert details and their history snapshots so they no longer name an erased address; rewrites the prose of documents and the queued messages, removes the keyed documents of the address (given their store, [`Buckets::keyed`]), and lists what a person has to decide |
//! | [`Jobs::set_case_legal_hold`] | sets or releases a case's legal hold and propagates it to the objects it references (state flag and S3 object lock) |
//!
//! The first three are also available one step at a time ([`Jobs::expired_days`],
//! [`Jobs::delete_expired_day`], [`Jobs::expire_credential_rows`],
//! [`Jobs::expire_captures_step`]), which is how the pass of the API runs them.
//!
//! Time comes from the state store's clock ([`StateStore::now`]).

use std::collections::BTreeSet;
use std::time::Duration;

use ipnet::IpNet;
use rsh_core::Timestamp;
use rsh_core::digest::Sha256Digest;
use rsh_core::event::FlatValue;
use rsh_core::ids::Id;
use serde::Serialize;

use crate::actor_state::CasActorStateStore;
use crate::error::{StoreError, StoreResult};
use crate::events::query::{max_timestamp, min_timestamp};
use crate::events::{
    AggregateQuery, AggregateResult, Aggregation, DeleteRequest, DimFilter, EventStore, Filter,
    RefKind, RefScope, RefSet, References, Rollup, Spare, TimeRange,
};
use crate::objects::{ObjectKind, ObjectStoreExt};
use crate::retention::RetentionPolicy;
use crate::state::audit::{MAX_AUDIT_DETAILS, canonical_json};
use crate::state::model::{
    Alert, Case, CaseItem, CaseItemKind, CaseStatus, ErasureRequest, ErasureStatus, ObjectRecord,
    TokenTrip, kind,
};
use crate::state::value::SqlField;
use crate::state::{
    AlertDetails, AuditInput, ChangeSet, Cond, CredentialRow, EnrichmentRow, Entity, FindingRow,
    ListQuery, Op, SessionRow, SqlValue, StateStore, StateStoreExt, Versioned, VisitRow,
};

mod documents;
mod erasure;
mod expiry;
mod keyed;
mod names;
mod notation;
mod recordings;
#[cfg(test)]
mod references_tests;
mod sessions;

pub use expiry::{
    CAPTURES_PER_STEP, CREDENTIAL_ROWS_PER_STEP, CaptureWalk, CredentialWalk, DayDelete,
    EventClass, MAX_DAYS_PER_RUN, StepGate,
};
pub use recordings::{
    LISTING_PATIENCE, LISTINGS_PER_STEP, ListingWalk, MAX_MANIFEST_BYTES, MAX_MANIFEST_OBJECTS,
    Manifest, ManifestReader, NewRecording, OBJECTS_PER_STEP, RECORDINGS_PER_STEP,
    RecordingErasure, RecordingExpiryReport, RecordingHold, RecordingWalk, UNREADABLE_AFTER,
    UPLOAD_GRACE, UnnamedWalk, recordings_since, register_recording,
};
pub use sessions::{AlertSessions, MAX_ALERT_SESSIONS, UNRECORDED_CUT, alert_key_digest};

pub use documents::{ListedReference, ListedWhy, MAX_LISTED, MAX_LISTED_FIELD};
pub use erasure::{OutboxPosition, PassPosition, Resume, RowPosition};
pub use notation::{ERASED, in_network, names_network, redact_addresses, redact_json};

/// Most records one job run lists from a table (bounds memory and run time; a later run
/// continues).
pub const MAX_RECORDS_PER_RUN: usize = 100_000;
/// Most distinct addresses an erasure collects for the roll-up deletion.
pub const MAX_ERASURE_ADDRESSES: u32 = 10_000;

/// Object stores by bucket kind.
#[derive(Default)]
pub struct Buckets<'a> {
    stores: Vec<(ObjectKind, &'a dyn ObjectStoreExt)>,
    /// How the manifests of recordings in the captures store are read.
    manifests: Option<&'a dyn ManifestReader>,
    /// The keyed documents (table `actor_state`).
    keyed: Option<&'a dyn CasActorStateStore>,
}

impl<'a> Buckets<'a> {
    /// No stores.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the store of `kind`.
    pub fn with(mut self, kind: ObjectKind, store: &'a dyn ObjectStoreExt) -> Self {
        self.stores.retain(|(k, _)| *k != kind);
        self.stores.push((kind, store));
        self
    }

    /// Says how the manifests of the recordings in the captures store are read. Without it
    /// the jobs know nothing of recordings: they neither expire nor mark them.
    pub fn reading(mut self, manifests: &'a dyn ManifestReader) -> Self {
        self.manifests = Some(manifests);
        self
    }

    /// Gives the keyed documents, so that an erasure removes what they keep of the source
    /// ([`ErasureReport::keyed_searched`]).
    pub fn keyed(mut self, store: &'a dyn CasActorStateStore) -> Self {
        self.keyed = Some(store);
        self
    }

    /// The reader of [`Buckets::reading`].
    pub fn manifests(&self) -> Option<&'a dyn ManifestReader> {
        self.manifests
    }

    /// The store of `kind`.
    pub fn get(&self, kind: ObjectKind) -> Option<&'a dyn ObjectStoreExt> {
        self.stores
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, s)| *s)
    }
}

/// The stores and policy the jobs work on.
pub struct Jobs<'a> {
    /// Events.
    pub events: &'a dyn EventStore,
    /// State (records, audit log, clock).
    pub state: &'a dyn StateStore,
    /// Object stores.
    pub objects: Buckets<'a>,
    /// Retention periods.
    pub policy: &'a RetentionPolicy,
    /// Actor recorded in the audit log (`system:retention`…).
    pub actor: &'a str,
}

/// Report of [`Jobs::expire_credentials`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CredentialExpiryReport {
    /// Credential events and per-secret roll-up rows before this were deleted.
    pub cutoff: Timestamp,
    /// Events deleted by this run.
    pub events_deleted: u64,
    /// `credential_records` rows deleted by this run.
    pub records_deleted: u64,
    /// The per-run limit stopped the row deletion; run it again.
    pub more: bool,
}

/// A pruned roll-up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RollupPruned {
    /// Roll-up table suffix.
    pub rollup: &'static str,
    /// Buckets before this were deleted.
    pub before: Timestamp,
}

/// Report of [`Jobs::downsample`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DownsampleReport {
    /// Days whose roll-ups were rebuilt, if any.
    pub rebuilt: Option<TimeRange>,
    /// Raw events deleted past `events_total_days`.
    pub events_expired: u64,
    /// Internal-decoy events deleted past `internal_events_days`.
    pub internal_events_expired: u64,
    /// Roll-ups pruned past their retention.
    pub rollups_pruned: Vec<RollupPruned>,
}

/// Report of [`Jobs::expire_captures`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CaptureExpiryReport {
    /// Captures created before this were candidates.
    pub cutoff: Option<Timestamp>,
    /// Candidate records examined.
    pub examined: u64,
    /// Captures deleted (object and record).
    pub deleted: u64,
    /// Bytes freed.
    pub bytes_deleted: u64,
    /// Kept: above low severity.
    pub kept_severity: u64,
    /// Kept: linked to a case.
    pub kept_case: u64,
    /// Kept: the object store refused deletion (legal hold or retention lock).
    pub kept_locked: u64,
    /// Records whose digest is malformed (left for an operator).
    pub malformed: u64,
    /// Captures that were due and could not be deleted; the next run tries them again.
    pub failed: u64,
    /// Which of them and why, the first few.
    pub failures: Vec<String>,
    /// The per-run limit stopped the job; run it again.
    pub more: bool,
}

/// What the age jobs would delete now ([`Jobs::expiry_preview`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct ExpiryPreview {
    /// Events: credential attempts, internal-decoy events and events past the total period.
    pub events: u64,
    /// `credential_records` rows.
    pub credential_records: u64,
    /// Captures (object and record).
    pub captures: u64,
    /// The captures were counted up to the per-run limit only.
    pub more: bool,
}

/// Report of [`Jobs::erase_source`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ErasureReport {
    /// Network erased.
    pub subject: String,
    /// Events deleted.
    pub events_deleted: u64,
    /// Addresses whose source roll-up rows were deleted.
    pub rollup_addresses: u64,
    /// The address collection hit [`MAX_ERASURE_ADDRESSES`]; run again.
    pub addresses_truncated: bool,
    /// Objects deleted (object and record).
    pub objects_deleted: u64,
    /// Objects kept as case evidence under legal hold.
    pub objects_held: u64,
    /// Honeytoken trips deleted.
    pub token_trips_deleted: u64,
    /// Alerts that reference the network (kept; for review).
    pub alerts_referencing: u64,
    /// Events exempted as held case evidence (by event id or session).
    pub held_event_ids: u64,
    /// Held sessions exempted.
    pub held_sessions: u64,
    /// Kept for compatibility, always 0: held case items pointing at content-keyed events
    /// (`h:…`) are now exempted by their store key (see `held_content_keys`).
    pub held_unexemptable: u64,
    /// Held case items pointing at content-keyed events (`h:…`), exempted by store key.
    pub held_content_keys: u64,
    /// Whether the source roll-up rows of the whole network were deleted by address range
    /// (also addresses that appear only in roll-ups); `false` when the event store offers
    /// only deletion by value and the network is too large to enumerate.
    pub rollup_network: bool,
    /// `sessions` rows deleted.
    pub sessions_deleted: u64,
    /// `sessions` rows kept as held case evidence.
    pub sessions_held: u64,
    /// `visits` rows deleted.
    pub visits_deleted: u64,
    /// `visits` rows kept (one of their sessions is held).
    pub visits_held: u64,
    /// `findings` rows deleted.
    pub findings_deleted: u64,
    /// `findings` rows kept (their session is held).
    pub findings_held: u64,
    /// `source_links` rows deleted.
    pub source_links_deleted: u64,
    /// Cluster memberships (`actor_links` of target kind `source`) deleted.
    pub actor_links_deleted: u64,
    /// `credential_records` rows deleted.
    pub credential_records_deleted: u64,
    /// `credential_records` rows kept (their session is held).
    pub credential_records_held: u64,
    /// `enrichment_updates` rows deleted.
    pub enrichment_updates_deleted: u64,
    /// `alerts` rows rewritten (address cleared, address tokens replaced in text).
    pub alerts_rewritten: u64,
    /// `alert_details` rows rewritten.
    pub alert_details_rewritten: u64,
    /// History snapshots rewritten (alerts and alert details).
    pub history_rewritten: u64,
    /// Recordings removed, with the objects that nothing else names.
    pub recordings_deleted: u64,
    /// Recordings kept as held case evidence.
    pub recordings_held: u64,
    /// Recordings whose manifest has not been read, so whose objects are not known: they are
    /// kept, and the request is not complete.
    pub recordings_unlisted: u64,
    /// Objects of recordings removed.
    pub recording_objects_deleted: u64,
    /// Objects left because something else names them, or may.
    pub recording_objects_kept: u64,
    /// Documents (the free text of cases, notes, approvals and other records, and the API's
    /// documents) rewritten to stop naming the network.
    pub documents_rewritten: u64,
    /// History snapshots of those rows rewritten.
    pub document_history_rewritten: u64,
    /// Places that still name the network and were left for a person: values a program
    /// reads, what a legal hold or a seal keeps, rendered files, keyed documents. Over all the
    /// runs of the request, at most [`MAX_LISTED`]; never the address.
    pub documents_listed: Vec<ListedReference>,
    /// How many places there are, also past [`MAX_LISTED`].
    pub documents_listed_total: u64,
    /// Queued messages (the outbox) rewritten to stop naming the network.
    pub outbox_rewritten: u64,
    /// The keyed documents (table `actor_state`: what the pipeline keeps of sessions, visits,
    /// findings, credentials and alerts, and the platform's own) were looked at: only with the
    /// store of [`Buckets::keyed`]. Without it, `completed` says nothing about them.
    pub keyed_searched: bool,
    /// Keyed documents of the source (its sessions, visits, findings, trips, credential and
    /// enrichment records, links and refused events) removed.
    pub keyed_deleted: u64,
    /// Keyed alert documents rewritten.
    pub keyed_rewritten: u64,
    /// Keyed documents of the source kept because a case under legal hold names their session.
    pub keyed_held: u64,
    /// The per-run limit stopped one of the table passes; run the request again.
    pub more: bool,
    /// Where the passes that examine rows go on, when `more`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resume: Option<Resume>,
}

/// Report of [`Jobs::set_case_legal_hold`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LegalHoldReport {
    /// Case.
    pub case: String,
    /// Hold set (`true`) or released.
    pub on: bool,
    /// Object records whose hold flag changed.
    pub records_updated: u64,
    /// Object-lock legal holds applied in object stores.
    pub storage_holds_applied: u64,
    /// Objects absent from their store.
    pub storage_missing: u64,
    /// Object-store errors (for example a bucket without object lock).
    pub storage_errors: Vec<String>,
    /// Object-lock holds set or lifted on the objects of the case's recordings.
    pub recording_holds_applied: u64,
    /// Recordings of the case whose manifest has not arrived: their objects are not marked.
    pub recordings_unlisted: u64,
    /// Recordings of the case that cannot be read: their objects are not marked.
    pub recordings_unreadable: u64,
    /// Sessions of the case that were recorded and whose recording cannot be told.
    pub recordings_unknown: u64,
    /// The sessions of the three counts above, the first few.
    pub recordings_uncovered: Vec<String>,
}

/// Which cases a question is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    /// Cases on legal hold: nothing removes their evidence, an erasure request included.
    LegalHold,
    /// The cases whose evidence retention keeps: on legal hold, open, or closed and inside the
    /// legal period (docs/06 §8: the life of the case plus the legal period).
    Retention,
    /// Every case: a stored file a case refers to outlives the captures period.
    Any,
    /// One case.
    One(Id<rsh_core::ids::kind::Case>),
}

/// Most cases, or values of one column, read in one query.
const CASES_PER_QUERY: usize = 500;

/// References kept in memory before they are written to the store in parts.
const SPILL_AT: usize = if cfg!(test) { 4 } else { 50_000 };

/// Where what cases name goes as it is read.
#[derive(Clone, Copy, Debug)]
enum Sink<'a> {
    /// Into memory, all of it.
    Memory,
    /// Sessions and files into memory, to compare rows and records with; event identifiers
    /// and keys nowhere: the caller does not ask for them.
    Rows,
    /// Into the set of a scope that a delete reads, in parts once they are many. What has
    /// left memory is asked for through [`Held::names`].
    Set(&'a RefScope),
    /// Among what is protected from deletes, in parts once they are many.
    Protect,
}

/// What some cases refer to ([`Jobs::refs`]).
#[derive(Debug, Default)]
struct Held {
    references: References,
    /// Event identifiers and store keys that left memory.
    moved_event_ids: u64,
    moved_keys: u64,
    /// The set being written in parts, and how many references it has so far.
    set: Option<(RefSet, u64)>,
}

impl Held {
    /// Event identifiers named; one that two cases name counts twice once they left memory.
    fn event_ids(&self) -> u64 {
        self.moved_event_ids
            .saturating_add(self.references.event_ids.len() as u64)
    }

    /// Store keys named, counted as [`Held::event_ids`].
    fn keys(&self) -> u64 {
        self.moved_keys
            .saturating_add(self.references.keys.len() as u64)
    }

    /// Where the sessions and files named are to be asked for: here, or, when they left
    /// memory, in the set of `scope`.
    fn names<'a>(&'a self, events: &'a dyn EventStore, scope: &'a RefScope) -> names::Names<'a> {
        match self.set {
            Some(_) => names::Names::Stored { events, scope },
            None => names::Names::Memory(&self.references),
        }
    }

    /// Takes everything out of memory.
    fn take_all(&mut self) -> References {
        let part = std::mem::take(&mut self.references);
        self.moved_event_ids = self
            .moved_event_ids
            .saturating_add(part.event_ids.len() as u64);
        self.moved_keys = self.moved_keys.saturating_add(part.keys.len() as u64);
        part
    }

    /// Takes the event identifiers and keys out of memory.
    fn take_events(&mut self) -> References {
        let part = References {
            event_ids: std::mem::take(&mut self.references.event_ids),
            keys: std::mem::take(&mut self.references.keys),
            ..References::default()
        };
        self.moved_event_ids = self
            .moved_event_ids
            .saturating_add(part.event_ids.len() as u64);
        self.moved_keys = self.moved_keys.saturating_add(part.keys.len() as u64);
        part
    }

    /// Whether a stored file is one the cases refer to.
    fn covers(&self, object: &ObjectRecord) -> bool {
        self.references.sha256.contains(&object.sha256)
            || object
                .session_id
                .as_ref()
                .is_some_and(|s| self.references.sessions.contains(s))
    }
}

fn days(n: u32) -> Duration {
    Duration::from_secs(RetentionPolicy::days_secs(n))
}

fn before(now: Timestamp, d: Duration) -> Timestamp {
    now.checked_sub(d)
        .unwrap_or(min_timestamp())
        .max(min_timestamp())
}

fn floor_day(t: Timestamp) -> Timestamp {
    Timestamp::from_unix_seconds(t.unix_seconds().div_euclid(86_400) * 86_400).unwrap_or(t)
}

fn ceil_day(t: Timestamp) -> Timestamp {
    let f = floor_day(t);
    if f == t {
        t
    } else {
        f.checked_add(Duration::from_secs(86_400)).unwrap_or(t)
    }
}

fn text(s: &str) -> SqlValue {
    SqlValue::Text(s.to_owned())
}

fn details<T: Serialize>(report: &T) -> serde_json::Value {
    serde_json::to_value(report).unwrap_or(serde_json::Value::Null)
}

/// Longest error text kept on a request and in the audit log, bytes.
const MAX_ERROR_BYTES: usize = 2 * 1024;
/// Longest text and list kept in audit details that had to be cut.
const CUT_TEXT_BYTES: usize = 1024;
const CUT_LIST: usize = 32;

/// `s`, cut at a character boundary to at most `most` bytes.
fn cut(s: &str, most: usize) -> String {
    let mut end = s.len().min(most);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default().to_owned()
}

fn shorten(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) if s.len() > CUT_TEXT_BYTES => *s = cut(s, CUT_TEXT_BYTES),
        serde_json::Value::Array(a) => {
            a.truncate(CUT_LIST);
            a.iter_mut().for_each(shorten);
        }
        serde_json::Value::Object(o) => o.values_mut().for_each(shorten),
        _ => {}
    }
}

/// `details` as the audit log takes them: never larger than [`MAX_AUDIT_DETAILS`], so that a
/// job that found much is not one whose record is refused.
fn fitted(mut details: serde_json::Value) -> serde_json::Value {
    if canonical_json(&details).len() <= MAX_AUDIT_DETAILS {
        return details;
    }
    shorten(&mut details);
    let bytes = canonical_json(&details).len();
    if bytes <= MAX_AUDIT_DETAILS {
        return details;
    }
    serde_json::json!({ "cut": true, "bytes": bytes })
}

/// What the audit log keeps of an erasure report: its counts. The places listed and where the
/// run stopped stay in the request.
fn audit_of(report: &ErasureReport) -> serde_json::Value {
    let mut v = details(report);
    if let Some(o) = v.as_object_mut() {
        o.remove("documents_listed");
        o.remove("resume");
    }
    fitted(v)
}

impl Jobs<'_> {
    async fn audit<T: Serialize>(
        &self,
        action: &str,
        subject_kind: &str,
        subject_id: &str,
        report: &T,
    ) -> StoreResult<()> {
        self.state
            .append_audit(
                self.actor,
                AuditInput::new(action, subject_kind, subject_id)
                    .with_details(fitted(details(report))),
            )
            .await
            .map(drop)
    }

    /// Removes an object record and its history, with an audit record.
    async fn purge<E: Entity>(
        &self,
        id: Id<E::Kind>,
        action: &str,
        why: serde_json::Value,
    ) -> StoreResult<()> {
        let kind_name = std::any::type_name::<E>()
            .rsplit("::")
            .next()
            .unwrap_or("record");
        let cs = ChangeSet::new(self.actor)
            .op(Op::Purge {
                table: E::TABLE,
                id: id.uuid(),
            })
            .audit(AuditInput::new(action, kind_name, id.to_string()).with_details(why));
        self.state.apply(&cs).await.map(drop)
    }

    /// The object records of the files `refs` covers, each once.
    async fn objects_of(&self, refs: &Held) -> StoreResult<Vec<Versioned<ObjectRecord>>> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for (column, values) in [
            ("sha256", &refs.references.sha256),
            ("session_id", &refs.references.sessions),
        ] {
            let values: Vec<SqlValue> = values.iter().map(|v| text(v)).collect();
            for chunk in values.chunks(CASES_PER_QUERY) {
                let found = self
                    .state
                    .list_all::<ObjectRecord>(
                        vec![Cond::In(column.into(), chunk.to_vec())],
                        MAX_RECORDS_PER_RUN,
                    )
                    .await?;
                out.extend(found.into_iter().filter(|v| seen.insert(v.record.id)));
            }
        }
        Ok(out)
    }

    /// The cases of `scope`.
    async fn cases(&self, scope: Scope) -> StoreResult<BTreeSet<Id<rsh_core::ids::kind::Case>>> {
        let now = self.state.now();
        let on_hold = vec![Cond::Eq("legal_hold".into(), SqlValue::Bool(true))];
        let queries = match scope {
            Scope::One(case) => return Ok(BTreeSet::from([case])),
            Scope::Any => vec![Vec::new()],
            Scope::LegalHold => vec![on_hold],
            Scope::Retention => vec![
                on_hold,
                vec![Cond::Ne("status".into(), CaseStatus::Closed.to_sql())],
                vec![Cond::Gt("retain_until".into(), SqlValue::Timestamp(now))],
                // Closed before the date was recorded: the period runs from the closure.
                vec![
                    Cond::IsNull("retain_until".into()),
                    Cond::Gt(
                        "closed_at".into(),
                        SqlValue::Timestamp(before(now, days(self.policy.case_legal_days))),
                    ),
                ],
            ],
        };
        let mut cases = BTreeSet::new();
        for conditions in queries {
            let found = self
                .state
                .list_all::<Case>(conditions, MAX_RECORDS_PER_RUN)
                .await?;
            cases.extend(found.into_iter().map(|c| c.record.id));
        }
        Ok(cases)
    }

    /// What the cases of `scope` refer to: the one place that answers it. An error (more
    /// records than a run reads included) deletes nothing.
    /// What the cases refer to that retention spares.
    pub async fn case_references(&self) -> StoreResult<crate::events::References> {
        Ok(self.refs(Scope::Retention, Sink::Memory).await?.references)
    }

    async fn refs(&self, scope: Scope, sink: Sink<'_>) -> StoreResult<Held> {
        let cases = self.cases(scope).await?;
        self.refs_of(cases, sink).await
    }

    /// What `cases` refer to, read page by page. With a [`Sink::Set`] the set is written when
    /// this returns, whole.
    async fn refs_of(
        &self,
        cases: BTreeSet<Id<rsh_core::ids::kind::Case>>,
        sink: Sink<'_>,
    ) -> StoreResult<Held> {
        let cases: Vec<Id<rsh_core::ids::kind::Case>> = cases.into_iter().collect();
        let mut held = Held::default();
        for chunk in cases.chunks(CASES_PER_QUERY) {
            let ids = chunk.iter().map(|c| c.to_sql()).collect();
            let of_cases = vec![Cond::In("case_id".into(), ids)];
            let mut q = ListQuery::new(self.state.limits().max_list_rows);
            q.conditions = of_cases.clone();
            loop {
                let page = self.state.list::<CaseItem>(&q).await?;
                for i in page.items {
                    // The sessions of an alert can be many: they go where the sink puts them
                    // before the next item is read.
                    let many = i.record.item_kind == CaseItemKind::Alert;
                    self.item_refs(i.record, &mut held).await?;
                    if many {
                        self.move_references(sink, &mut held).await?;
                    }
                }
                self.move_references(sink, &mut held).await?;
                match page.next {
                    Some(n) => q.after = Some(n),
                    None => break,
                }
            }
            // Alerts linked from the alert: they name the case, no item does. The details
            // keep the identifier as text, and that is where the alert page puts it.
            let mut linked = BTreeSet::new();
            let mut q = ListQuery::new(self.state.limits().max_list_rows);
            q.conditions = of_cases;
            loop {
                let page = self.state.list::<Alert>(&q).await?;
                linked.extend(page.items.into_iter().map(|a| a.record.id));
                match page.next {
                    Some(n) => q.after = Some(n),
                    None => break,
                }
            }
            let names = chunk
                .iter()
                .map(|c| SqlValue::Text(c.to_string()))
                .collect();
            let mut q = ListQuery::new(self.state.limits().max_list_rows);
            q.conditions = vec![Cond::In("case_id".into(), names)];
            loop {
                let page = self.state.list::<AlertDetails>(&q).await?;
                linked.extend(page.items.into_iter().map(|d| d.record.id));
                match page.next {
                    Some(n) => q.after = Some(n),
                    None => break,
                }
            }
            for alert in linked {
                let of_alert = self.alert_sessions(alert).await?.sessions;
                held.references.sessions.extend(of_alert);
                self.move_references(sink, &mut held).await?;
            }
        }
        self.finish_refs(sink, &mut held).await?;
        Ok(held)
    }

    /// Adds what one case item refers to.
    async fn item_refs(&self, i: CaseItem, held: &mut Held) -> StoreResult<()> {
        let refs = &mut held.references;
        if let Some(s) = i.sha256 {
            refs.sha256.insert(s);
        }
        match i.item_kind {
            CaseItemKind::Event if i.item_ref.starts_with("h:") => {
                refs.keys.insert(i.item_ref);
            }
            CaseItemKind::Event => {
                refs.event_ids.insert(i.item_ref);
            }
            CaseItemKind::Session => {
                refs.sessions.insert(i.item_ref);
            }
            CaseItemKind::Object => {
                refs.sha256.insert(i.item_ref);
            }
            CaseItemKind::Alert => {
                if let Ok(id) = i.item_ref.parse() {
                    refs.sessions
                        .extend(self.alert_sessions(id).await?.sessions);
                }
            }
            CaseItemKind::Actor | CaseItemKind::Indicator | CaseItemKind::Note => {}
        }
        Ok(())
    }

    /// Takes what was read out of memory when the sink has somewhere for it and it is much.
    async fn move_references(&self, sink: Sink<'_>, held: &mut Held) -> StoreResult<()> {
        let many = held.references.len() >= SPILL_AT;
        match sink {
            Sink::Memory => {}
            Sink::Rows => drop(held.take_events()),
            Sink::Set(scope) if many => {
                let part = held.take_all();
                let set = match held.set {
                    Some((set, _)) => set,
                    None => self.events.open_references(scope).await?,
                };
                self.events.append_references(scope, set, &part).await?;
                let before = held.set.map_or(0, |(_, n)| n);
                held.set = Some((set, before.saturating_add(part.len() as u64)));
            }
            Sink::Protect if many => {
                let part = held.take_all();
                self.events.add_protected(&part).await?;
            }
            Sink::Set(_) | Sink::Protect => {}
        }
        Ok(())
    }

    /// Writes what is left where the sink puts it.
    async fn finish_refs(&self, sink: Sink<'_>, held: &mut Held) -> StoreResult<()> {
        match (sink, held.set) {
            (Sink::Set(scope), Some((set, count))) => {
                // What was read since the last part.
                let rest = &held.references;
                self.events.append_references(scope, set, rest).await?;
                let count = count.saturating_add(rest.len() as u64);
                self.events.seal_references(scope, set, count).await?;
            }
            (Sink::Set(scope), None) => {
                self.events.set_references(scope, &held.references).await?;
            }
            (Sink::Protect, _) if !held.references.is_empty() => {
                self.events.add_protected(&held.references).await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Executes an erasure request: deletes the events, source roll-up rows, objects,
    /// honeytoken trips and pipeline rows of the request's network, except evidence of cases
    /// under legal hold; rewrites the alert rows, alert details and history snapshots that
    /// name an erased address; stores the report in the request and marks it completed (or
    /// leaves it running when a per-run limit stopped a pass: run it again). A run that fails
    /// (its delete of events stopped by a protection, say) leaves the request `failed` with
    /// the reason in its report, and no set of references behind.
    pub async fn erase_source(
        &self,
        request: Id<kind::ErasureRequest>,
    ) -> StoreResult<ErasureReport> {
        self.erase_source_bounded(request, MAX_RECORDS_PER_RUN)
            .await
    }

    /// [`Jobs::erase_source`] examining at most about `bound` rows in each pass.
    async fn erase_source_bounded(
        &self,
        request: Id<kind::ErasureRequest>,
        bound: usize,
    ) -> StoreResult<ErasureReport> {
        let req = self
            .state
            .get::<ErasureRequest>(request)
            .await?
            .ok_or_else(|| StoreError::NotFound {
                kind: "erasure request",
                id: request.to_string(),
            })?;
        let done = self.erase_run(&req, bound).await;
        if let Err(e) = &done {
            self.not_finished(&req, e).await;
        }
        done
    }

    /// Records on the request that a run of it did not finish, and why, and drops the set of
    /// references it had written. What cannot be recorded is logged: the run's own error is
    /// what the caller gets.
    async fn not_finished(&self, req: &Versioned<ErasureRequest>, why: &StoreError) {
        let request_id = req.record.id.to_string();
        let mut error = cut(&why.to_string(), MAX_ERROR_BYTES);
        let scope = RefScope::Erasure(request_id.clone());
        if let Err(e) = self.events.drop_references(&scope).await {
            error = format!("{error}; its set of references was not dropped: {e}");
        }
        if let Err(e) = self.record_failure(req, &error).await {
            tracing::warn!(request = %request_id, error = %e, "failed erasure not recorded");
        }
    }

    /// Marks the request `failed` as it stands now, with `error` in its report, and audits
    /// it. A request that another run completed since this one read it is left as it is.
    async fn record_failure(
        &self,
        req: &Versioned<ErasureRequest>,
        error: &str,
    ) -> StoreResult<()> {
        let id = req.record.id;
        let request_id = id.to_string();
        let record = AuditInput::new("erasure.failed", "ErasureRequest", &request_id)
            .with_details(fitted(serde_json::json!({ "error": error })));
        let marked = match self.state.get::<ErasureRequest>(id).await? {
            Some(current)
                if current.meta.revision == req.meta.revision
                    || current.record.status != ErasureStatus::Completed =>
            {
                let mut failed = current.record.clone();
                failed.status = ErasureStatus::Failed;
                match failed.report.as_object_mut() {
                    Some(report) => {
                        report.insert("error".into(), error.into());
                    }
                    None => failed.report = serde_json::json!({ "error": error }),
                }
                let cs = self
                    .updated(&failed, current.meta.revision)
                    .audit(record.clone());
                self.state.apply(&cs).await.map(drop)
            }
            _ => {
                return self.state.append_audit(self.actor, record).await.map(drop);
            }
        };
        if marked.is_err() {
            self.state.append_audit(self.actor, record).await?;
        }
        marked
    }

    /// The change set that replaces the request at `revision`, with the record of that.
    fn updated(&self, request: &ErasureRequest, revision: i64) -> ChangeSet {
        ChangeSet::new(self.actor)
            .op(Op::Update {
                table: ErasureRequest::TABLE,
                id: request.id.uuid(),
                expected_revision: revision,
                values: request.to_row(),
            })
            .audit(
                AuditInput::new(
                    "erasure_requests.update",
                    "ErasureRequest",
                    request.id.to_string(),
                )
                .with_details(serde_json::json!({ "revision": revision.saturating_add(1) })),
            )
    }

    /// One run of `req`.
    async fn erase_run(
        &self,
        req: &Versioned<ErasureRequest>,
        bound: usize,
    ) -> StoreResult<ErasureReport> {
        let request = req.record.id;
        // Events carry IPv4-mapped addresses as IPv4: so must the subject.
        let subject: IpNet = notation::canonical_network(req.record.subject);
        // Where an earlier run of this request stopped.
        let mut resume: Resume = req
            .record
            .report
            .get("resume")
            .and_then(|v| serde::Deserialize::deserialize(v).ok())
            .unwrap_or_default();
        let request_id = request.to_string();
        let now = self.state.now();
        // Before the cases are read: a hold recorded meanwhile is spared too.
        let since = self.events.reference_mark().await?;
        // They are written, as they are read, into a set of this request's own, which the
        // delete of events reads as it runs, and the passes after it ask.
        let scope = RefScope::Erasure(request_id.clone());
        let held = self.refs(Scope::LegalHold, Sink::Set(&scope)).await?;
        let names = held.names(self.events, &scope);
        let mut report = ErasureReport {
            subject: subject.to_string(),
            held_event_ids: held.event_ids(),
            held_sessions: names.count(RefKind::Session).await?,
            held_content_keys: held.keys(),
            ..ErasureReport::default()
        };
        let cidr = Filter::Cidr {
            column: "source_ip".into(),
            value: subject.to_string(),
        };

        // Addresses of the network, collected before the events go: the roll-up deletion by
        // value and the probes of text columns use them.
        let mut known = erasure::Known::default();
        if subject.prefix_len() == subject.max_prefix_len() {
            known.add(subject.addr(), MAX_ERASURE_ADDRESSES as usize);
        }
        let window = TimeRange::new(
            before(now, days(399)),
            now.checked_add(Duration::from_secs(86_400)).unwrap_or(now),
        );
        let top = self
            .events
            .aggregate(&AggregateQuery {
                range: window,
                filter: cidr.clone(),
                aggregation: Aggregation::TopN {
                    column: "source_ip".into(),
                    limit: MAX_ERASURE_ADDRESSES,
                },
            })
            .await?;
        if let AggregateResult::Terms(terms) = top {
            report.addresses_truncated = terms.len() >= MAX_ERASURE_ADDRESSES as usize;
            for t in terms {
                if let FlatValue::String(a) = t.key
                    && let Ok(ip) = a.parse::<std::net::IpAddr>()
                {
                    known.add(ip, MAX_ERASURE_ADDRESSES as usize);
                }
            }
        }

        // Events, sparing held evidence (by event id, by store key for events without one,
        // by session and by file): the set written above, with whatever is protected after
        // the mark.
        report.events_deleted = self
            .events
            .delete_sparing(
                &DeleteRequest {
                    // Up to a year ahead: events stamped by a sensor with a wrong clock.
                    range: TimeRange::new(
                        min_timestamp(),
                        now.checked_add(days(366))
                            .unwrap_or(now)
                            .min(max_timestamp()),
                    ),
                    filter: cidr,
                },
                &Spare {
                    scope: scope.clone(),
                    since,
                },
            )
            .await?;

        // Source roll-ups (per address and per session): the whole network by range where the
        // store can, else by value.
        let addresses: Vec<String> = known.addresses.iter().cloned().collect();
        let mut by_network = true;
        for rollup in Rollup::BY_SOURCE {
            match self
                .events
                .delete_rollup_network(rollup, "source_ip", subject)
                .await
            {
                Ok(()) => continue,
                Err(e) if e.is_retryable() => return Err(e),
                Err(_) => by_network = false,
            }
            for chunk in addresses.chunks(500) {
                self.events
                    .delete_rollup_rows(
                        rollup,
                        None,
                        Some(&DimFilter {
                            dim: "source_ip".into(),
                            values: chunk.to_vec(),
                        }),
                    )
                    .await?;
            }
        }
        report.rollup_network = by_network;
        report.rollup_addresses = addresses.len() as u64;

        // Objects.
        let within = vec![Cond::Within("source_ip".into(), subject)];
        let records = self
            .state
            .list_all::<ObjectRecord>(within.clone(), MAX_RECORDS_PER_RUN)
            .await?;
        let sessions = records.iter().filter_map(|v| v.record.session_id.clone());
        let sessions = names.among(RefKind::Session, sessions.collect()).await?;
        let files = records.iter().map(|v| v.record.sha256.clone());
        let files = names.among(RefKind::Sha256, files.collect()).await?;
        for v in records {
            let r = &v.record;
            if let Some(ip) = erasure::host_of_net(r.source_ip) {
                known.add(ip, MAX_ERASURE_ADDRESSES as usize);
            }
            let session_held = r.session_id.as_ref().is_some_and(|s| sessions.contains(s));
            if r.legal_hold || files.contains(&r.sha256) || session_held {
                report.objects_held += 1;
                continue;
            }
            if let (Ok(sha), Some(store)) =
                (Sha256Digest::parse(&r.sha256), self.objects.get(r.kind))
            {
                // Every version: in a versioned bucket a plain delete only adds a marker.
                match store.purge_versions(&sha).await {
                    Ok(_) => {}
                    Err(StoreError::Forbidden(_)) => {
                        report.objects_held += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            self.purge::<ObjectRecord>(
                r.id,
                "objects.erase",
                serde_json::json!({ "erasure": request_id, "sha256": r.sha256 }),
            )
            .await?;
            report.objects_deleted += 1;
        }

        // Recordings: the objects of the source's sessions that nothing else needs.
        let recordings = self.erase_recordings(subject, &names).await?;
        report.recordings_deleted = recordings.deleted;
        report.recordings_held = recordings.held;
        report.recordings_unlisted = recordings.unlisted;
        report.recording_objects_deleted = recordings.objects_deleted;
        report.recording_objects_kept = recordings.objects_kept;
        report.more |= recordings.more;

        // Honeytoken trips.
        let trips = self
            .state
            .list_all::<TokenTrip>(within.clone(), MAX_RECORDS_PER_RUN)
            .await?;
        for t in trips {
            if let Some(ip) = erasure::host_of_net(t.record.source_ip) {
                known.add(ip, MAX_ERASURE_ADDRESSES as usize);
            }
            self.purge::<TokenTrip>(
                t.record.id,
                "honeytoken_trips.erase",
                serde_json::json!({ "erasure": request_id }),
            )
            .await?;
            report.token_trips_deleted += 1;
        }

        // Pipeline and intake tables.
        let audit = ("erase", "ErasureRequest", request_id.as_str());
        let r = self
            .erase_rows::<SessionRow>(
                within.clone(),
                audit,
                (&names, &|s: &SessionRow| vec![s.id.to_string()]),
                &|s: &SessionRow| s.source_ip,
                &mut known,
                (&mut resume.sessions, bound),
            )
            .await?;
        (report.sessions_deleted, report.sessions_held) = (r.deleted, r.kept);
        report.more |= r.more;
        let r = self
            .erase_rows::<VisitRow>(
                within.clone(),
                audit,
                (&names, &|v: &VisitRow| v.sessions.clone()),
                &|v: &VisitRow| v.source_ip,
                &mut known,
                (&mut resume.visits, bound),
            )
            .await?;
        (report.visits_deleted, report.visits_held) = (r.deleted, r.kept);
        report.more |= r.more;
        let r = self
            .erase_rows::<FindingRow>(
                within.clone(),
                audit,
                (&names, &|f: &FindingRow| {
                    f.session_id.iter().cloned().collect()
                }),
                &|f: &FindingRow| f.source_ip,
                &mut known,
                (&mut resume.findings, bound),
            )
            .await?;
        (report.findings_deleted, report.findings_held) = (r.deleted, r.kept);
        report.more |= r.more;
        let r = self
            .erase_rows::<CredentialRow>(
                within.clone(),
                audit,
                (&names, &|c: &CredentialRow| {
                    c.session_id.iter().cloned().collect()
                }),
                &|c: &CredentialRow| c.source_ip,
                &mut known,
                (&mut resume.credential_records, bound),
            )
            .await?;
        (
            report.credential_records_deleted,
            report.credential_records_held,
        ) = (r.deleted, r.kept);
        report.more |= r.more;
        let r = self
            .erase_rows::<EnrichmentRow>(
                within.clone(),
                audit,
                (&names, &|_| Vec::new()),
                &|e: &EnrichmentRow| e.source_ip,
                &mut known,
                (&mut resume.enrichment_updates, bound),
            )
            .await?;
        report.enrichment_updates_deleted = r.deleted;
        report.more |= r.more;
        let r = self
            .erase_source_links(
                &subject,
                &known,
                &request_id,
                (&mut resume.source_links, bound),
            )
            .await?;
        report.source_links_deleted = r.deleted;
        report.more |= r.more;
        let r = self
            .erase_actor_links(
                &subject,
                &known,
                &request_id,
                (&mut resume.actor_links, bound),
            )
            .await?;
        report.actor_links_deleted = r.deleted;
        report.more |= r.more;

        // Alerts: counted, then rewritten with their history.
        report.alerts_referencing = self.state.count_rows(Alert::TABLE, &within, false).await?;
        let (alerts, alert_details) = self
            .rewrite_alerts(&subject, &known, &request_id, &mut resume, bound)
            .await?;
        report.alerts_rewritten = alerts.rows;
        report.alert_details_rewritten = alert_details.rows;
        report.history_rewritten = alerts.history.saturating_add(alert_details.history);
        report.more |= alerts.more || alert_details.more;

        // The documents: rewritten where they are prose, listed elsewhere. What earlier
        // runs of an unfinished request listed stays listed.
        let mut listing = documents::Listing::default();
        if req.record.report.get("resume").is_some() {
            listing = documents::Listing::of(&req.record.report);
        }
        let holds = documents::Holds::new(&self.cases(Scope::LegalHold).await?);
        let found = self
            .erase_documents(
                &subject,
                &holds,
                &request_id,
                &mut resume.documents,
                (bound, &mut listing),
            )
            .await?;
        report.documents_rewritten = found.rewritten;
        report.document_history_rewritten = found.history;
        report.more |= found.more;

        if let Some(keyed) = self.objects.keyed {
            let found = self
                .erase_keyed(
                    keyed,
                    &subject,
                    &names,
                    &request_id,
                    (&mut resume.keyed, bound, &mut listing),
                )
                .await?;
            report.keyed_searched = true;
            report.keyed_deleted = found.deleted;
            report.keyed_rewritten = found.rewritten;
            report.keyed_held = found.held;
            report.more |= found.more;
        }
        report.documents_listed_total = listing.total();
        report.documents_listed = listing.into_places();

        let (rewritten, more) = self
            .erase_outbox(&subject, (&mut resume.outbox, bound))
            .await?;
        report.outbox_rewritten = rewritten;
        report.more |= more;

        // Nothing asks what is held any more.
        self.events.drop_references(&scope).await?;

        report.addresses_truncated |= known.truncated;
        report.resume = report.more.then_some(resume);

        let mut done = req.record.clone();
        done.report = details(&report);
        done.status = ErasureStatus::Pending;
        if !report.more {
            done.status = ErasureStatus::Completed;
            done.completed_at = Some(now);
        }
        // One change set: a request is never stored as done without its record.
        let cs = self.updated(&done, req.meta.revision).audit(
            AuditInput::new("erasure.execute", "ErasureRequest", &request_id)
                .with_details(audit_of(&report)),
        );
        self.state.apply(&cs).await?;
        Ok(report)
    }

    /// Sets or releases a case's legal hold and recomputes the hold of every object the case
    /// references (directly, by digest, or through a session): an object stays held while any
    /// held case references it.
    pub async fn set_case_legal_hold(
        &self,
        case: Id<rsh_core::ids::kind::Case>,
        on: bool,
    ) -> StoreResult<LegalHoldReport> {
        let current = self
            .state
            .get::<Case>(case)
            .await?
            .ok_or_else(|| StoreError::NotFound {
                kind: "case",
                id: case.to_string(),
            })?;
        if current.record.legal_hold != on {
            let mut c = current.record.clone();
            c.legal_hold = on;
            self.state
                .update(self.actor, &c, current.meta.revision)
                .await?;
        }
        self.mark_case_objects(case, on).await
    }

    /// The object holds of [`Jobs::set_case_legal_hold`] alone: those of the files `case`
    /// refers to, as they stand with the case held (`on`) or not. The case's own record is not
    /// touched, so what the passes spare does not change.
    pub async fn mark_case_objects(
        &self,
        case: Id<rsh_core::ids::kind::Case>,
        on: bool,
    ) -> StoreResult<LegalHoldReport> {
        let of_case = self.refs(Scope::One(case), Sink::Rows).await?;
        let mut others = self.cases(Scope::LegalHold).await?;
        others.remove(&case);
        let others = self.refs_of(others, Sink::Rows).await?;
        let mut report = LegalHoldReport {
            case: case.to_string(),
            on,
            ..LegalHoldReport::default()
        };
        // Buckets without object lock: none of their objects is asked about again.
        let mut unlockable = Vec::new();
        for v in self.objects_of(&of_case).await? {
            let r = &v.record;
            let desired = on || others.covers(r);
            if r.legal_hold != desired {
                let mut updated = r.clone();
                updated.legal_hold = desired;
                self.state
                    .update(self.actor, &updated, v.meta.revision)
                    .await?;
                report.records_updated += 1;
            }
            let (Ok(sha), Some(store)) = (Sha256Digest::parse(&r.sha256), self.objects.get(r.kind))
            else {
                continue;
            };
            if unlockable.contains(&r.kind) {
                continue;
            }
            match store.set_legal_hold(&sha, desired).await {
                Ok(()) => report.storage_holds_applied += 1,
                Err(StoreError::NotFound { .. }) => report.storage_missing += 1,
                Err(e) if !e.is_retryable() => {
                    if matches!(e, StoreError::Rejected(_)) {
                        unlockable.push(r.kind);
                    }
                    if report.storage_errors.len() < 20 {
                        report.storage_errors.push(e.to_string());
                    }
                }
                Err(e) => return Err(e),
            }
        }
        let recordings = self
            .mark_recordings(&of_case.references.sessions, on, &others)
            .await?;
        report.recording_holds_applied = recordings.applied;
        report.recordings_unlisted = recordings.unlisted;
        report.recordings_unreadable = recordings.unreadable;
        report.recordings_unknown = recordings.unknown;
        report.recordings_uncovered = recordings.uncovered;
        report.storage_missing += recordings.missing;
        for e in recordings.errors {
            if report.storage_errors.len() < 20 {
                report.storage_errors.push(e);
            }
        }
        self.audit("case.legal_hold", "Case", &case.to_string(), &report)
            .await?;
        Ok(report)
    }
}
