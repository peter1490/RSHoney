//! Retention and privacy jobs (docs/06 §8): plain async functions a scheduler calls. Each
//! returns a report, writes an audit record, and is safe to re-run (a second run finds nothing
//! left to do, or redoes idempotent work).
//!
//! # The deletion rule
//!
//! Everything that deletes by age follows it: the jobs here, and the rules put on a store so
//! that it deletes by itself (the events TTL, a bucket lifecycle rule).
//!
//! **Data is deleted by age only when it is older than the period stored for its class,
//! retention is applied by this deployment, and no case that is open, on legal hold or inside
//! its legal period refers to it, by any link.**
//!
//! 1. One place says what a case refers to: its items (events, sessions, files, alerts, and
//!    token trips through their evidence) and the alerts that name it, on their row
//!    (`alerts.case_id`) or their details (`alert_details.case_id`, where linking an alert
//!    from the alert page writes it), with the sessions of all those alerts.
//! 2. A store's own rule cannot spare a row. It exists only while it can reach nothing a case
//!    refers to. Otherwise the jobs, which can spare, do the deleting.
//! 3. Protection starts before the call that asks for it answers: no rule reaches the data
//!    from there on, or the call answers an error.
//! 4. Data is released (a shorter period, the end of a legal period, a lifted hold) only once
//!    the new state is stored, and then by a later pass, never by the call.
//! 5. Nothing is deleted before it was counted: the first pass only counts
//!    ([`Jobs::expiry_preview`]).
//! 6. Migrations and start-up set no rule that deletes.
//!
//! An erasure request is not deletion by age: a legal hold alone stops it. This module does
//! 1, 2 (in [`Jobs::holds_events`]) and the sparing; the caller does the rest.
//!
//! | Job | What |
//! |---|---|
//! | [`Jobs::expire_credentials`] | deletes `rshoney.credential` events, per-secret roll-ups and `credential_records` rows older than `credentials_days`; user-name aggregates stay |
//! | [`Jobs::downsample`] | rebuilds roll-ups of settled days, deletes raw events past `events_total_days` (and internal-decoy events past `internal_events_days`), prunes roll-ups past their retention |
//! | [`Jobs::expire_captures`] | deletes captures older than `captures_days` unless flagged, on legal hold, referred to by a case or above low severity |
//! | [`Jobs::expiry_preview`] | counts what the three jobs above would delete now |
//! | [`Jobs::keep_case_objects`] | takes the expiry tag off the stored files that cases refer to |
//! | [`Jobs::erase_source`] | executes an [`ErasureRequest`]: events, source roll-ups, objects, honeytoken trips, the pipeline and intake rows (sessions, visits, findings, source links, cluster memberships, credential records, enrichment updates) of an address block, except case evidence under legal hold; rewrites alert rows, alert details and their history snapshots so they no longer name an erased address |
//! | [`Jobs::set_case_legal_hold`] | sets or releases a case's legal hold and propagates it to the objects it references (state flag and S3 object lock) |
//!
//! Time comes from the state store's clock ([`StateStore::now`]).

use std::collections::BTreeSet;
use std::time::Duration;

use ipnet::IpNet;
use rsh_core::digest::Sha256Digest;
use rsh_core::event::FlatValue;
use rsh_core::ids::Id;
use rsh_core::{Severity, Timestamp};
use serde::Serialize;

use crate::error::{StoreError, StoreResult};
use crate::events::query::{max_timestamp, min_timestamp};
use crate::events::{
    AggregateQuery, AggregateResult, Aggregation, DeleteRequest, DimFilter, EventStore, Filter,
    Rollup, TimeRange,
};
use crate::objects::{ObjectKind, ObjectStoreExt};
use crate::retention::RetentionPolicy;
use crate::state::model::{
    Alert, Case, CaseItem, CaseItemKind, CaseStatus, ErasureRequest, ErasureStatus, ObjectRecord,
    TokenTrip, kind,
};
use crate::state::value::SqlField;
use crate::state::{
    AlertDetails, AuditInput, ChangeSet, Cond, CredentialRow, EnrichmentRow, Entity, FindingRow,
    ListQuery, Op, SessionRow, SqlValue, StateStore, StateStoreExt, Versioned, VisitRow,
};

mod erasure;

pub use erasure::{
    ERASED, PassPosition, Resume, RowPosition, in_network, names_network, redact_addresses,
    redact_json,
};

/// Most records one job run lists from a table (bounds memory and run time; a later run
/// continues).
pub const MAX_RECORDS_PER_RUN: usize = 100_000;
/// Most distinct addresses an erasure collects for the roll-up deletion.
pub const MAX_ERASURE_ADDRESSES: u32 = 10_000;

/// Object stores by bucket kind.
#[derive(Default)]
pub struct Buckets<'a> {
    stores: Vec<(ObjectKind, &'a dyn ObjectStoreExt)>,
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

/// What some cases refer to ([`Jobs::refs`]).
#[derive(Debug, Default)]
struct Held {
    event_ids: BTreeSet<String>,
    content_keys: BTreeSet<String>,
    sessions: BTreeSet<String>,
    shas: BTreeSet<String>,
}

/// Most values in one exclusion list (the events store refuses longer ones).
const HELD_PER_LIST: usize = 1_000;

impl Held {
    /// Whether any event can be evidence: by id, by store key, by session or by the digest of
    /// the file it is about.
    fn holds_events(&self) -> bool {
        !(self.event_ids.is_empty()
            && self.content_keys.is_empty()
            && self.sessions.is_empty()
            && self.shas.is_empty())
    }

    /// Whether a stored file is one the cases refer to.
    fn covers(&self, object: &ObjectRecord) -> bool {
        self.shas.contains(&object.sha256)
            || object
                .session_id
                .as_ref()
                .is_some_and(|s| self.sessions.contains(s))
    }

    /// Conditions an event must meet to be none of the held ones.
    fn spared(&self) -> Vec<Filter> {
        let mut out = Vec::new();
        for (column, values) in [
            ("event_id", &self.event_ids),
            (crate::events::columns::KEY_COLUMN, &self.content_keys),
            ("rshoney_session_id", &self.sessions),
            ("file_hash_sha256", &self.shas),
        ] {
            let values: Vec<&str> = values.iter().map(String::as_str).collect();
            for chunk in values.chunks(HELD_PER_LIST) {
                out.push(Filter::negate(Filter::is_in(column, chunk.iter().copied())));
            }
        }
        out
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
                AuditInput::new(action, subject_kind, subject_id).with_details(details(report)),
            )
            .await
            .map(drop)
    }

    async fn delete_events(&self, to: Timestamp, filter: Filter) -> StoreResult<u64> {
        if to <= min_timestamp() {
            return Ok(0);
        }
        self.events
            .delete(&DeleteRequest {
                range: TimeRange::new(min_timestamp(), to),
                filter,
            })
            .await
    }

    /// Whether a case whose evidence retention keeps names events (by id, store key, session,
    /// alert or file digest). While it does, an age rule of the events store would delete
    /// evidence: the retention rules then leave deletion to [`Jobs::expire_credentials`] and
    /// [`Jobs::downsample`], which spare it.
    pub async fn holds_events(&self) -> StoreResult<bool> {
        Ok(self.refs(Scope::Retention).await?.holds_events())
    }

    /// Deletes credential-attempt events and per-secret roll-up rows older than
    /// `credentials_days`, except the evidence of protected cases. The user-name roll-up is not
    /// touched: user names stay in aggregate.
    pub async fn expire_credentials(&self) -> StoreResult<CredentialExpiryReport> {
        let now = self.state.now();
        let cutoff = before(now, days(self.policy.credentials_days));
        let held = self.refs(Scope::Retention).await?;
        let mut filters = vec![Filter::eq("event_dataset", "rshoney.credential")];
        filters.extend(held.spared());
        let events_deleted = self.delete_events(cutoff, Filter::and(filters)).await?;
        self.events
            .delete_rollup_rows(Rollup::CredentialDaily, Some(cutoff), None)
            .await?;
        let mut ignored = erasure::Known::default();
        let rows = self
            .erase_rows::<CredentialRow>(
                vec![Cond::Lt("observed_at".into(), SqlValue::Timestamp(cutoff))],
                ("expire", "EventStore", "credentials"),
                &|r| {
                    r.session_id
                        .as_ref()
                        .is_some_and(|s| held.sessions.contains(s))
                },
                &|_| None,
                &mut ignored,
                (&mut erasure::RowPosition::default(), MAX_RECORDS_PER_RUN),
            )
            .await?;
        let report = CredentialExpiryReport {
            cutoff,
            events_deleted,
            records_deleted: rows.deleted,
            more: rows.more,
        };
        self.audit(
            "retention.credentials",
            "EventStore",
            "credentials",
            &report,
        )
        .await?;
        Ok(report)
    }

    /// Rebuilds the roll-ups of the `days_back` whole days that ended `downsample_lag_hours`
    /// ago (never days old enough to have lost credential events), then deletes raw events past
    /// their retention and prunes roll-ups past theirs.
    pub async fn downsample(&self, days_back: u32) -> StoreResult<DownsampleReport> {
        let p = self.policy;
        let now = self.state.now();
        let lag = Duration::from_secs(u64::from(p.downsample_lag_hours) * 3_600);
        let end = floor_day(before(now, lag));
        let earliest = ceil_day(before(now, days(p.credentials_days)));
        let start = before(end, days(days_back)).max(earliest);
        let rebuilt = if days_back > 0 && start < end {
            let range = TimeRange::new(start, end);
            self.events.rebuild_rollups(&range).await?;
            Some(range)
        } else {
            None
        };
        let held = self.refs(Scope::Retention).await?;
        let spare_and = |mut filters: Vec<Filter>| {
            filters.extend(held.spared());
            if filters.is_empty() {
                Filter::All
            } else {
                Filter::and(filters)
            }
        };
        let events_expired = self
            .delete_events(
                before(now, days(p.events_total_days)),
                spare_and(Vec::new()),
            )
            .await?;
        let internal_events_expired = match p.internal_events_days {
            Some(d) => {
                self.delete_events(
                    before(now, days(d)),
                    spare_and(vec![Filter::eq(
                        "rshoney_decoy_exposure",
                        rsh_core::ExposureClass::Internal.as_str(),
                    )]),
                )
                .await?
            }
            None => 0,
        };
        let mut rollups_pruned = Vec::new();
        for r in Rollup::ALL {
            let spec = r.spec();
            if let Some(d) = spec.retention.days(p) {
                let cut = before(now, days(d));
                self.events.delete_rollup_rows(r, Some(cut), None).await?;
                rollups_pruned.push(RollupPruned {
                    rollup: spec.suffix,
                    before: cut,
                });
            }
        }
        let report = DownsampleReport {
            rebuilt,
            events_expired,
            internal_events_expired,
            rollups_pruned,
        };
        self.audit("retention.downsample", "EventStore", "events", &report)
            .await?;
        Ok(report)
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

    /// Deletes captures older than `captures_days` that are not flagged, not on legal hold,
    /// not referred to by a case and not above low severity: the object first, then its record
    /// (a failure between the two is finished by the next run).
    pub async fn expire_captures(&self) -> StoreResult<CaptureExpiryReport> {
        let store = self
            .objects
            .get(ObjectKind::Capture)
            .ok_or_else(|| StoreError::invalid("no object store for captures"))?;
        let report = self.walk_captures(Some(store)).await?;
        self.audit("retention.captures", "ObjectStore", "captures", &report)
            .await?;
        Ok(report)
    }

    /// Goes over the captures past their period; deletes those nothing keeps when `store` is
    /// given, else counts them in `deleted`.
    async fn walk_captures(
        &self,
        store: Option<&dyn ObjectStoreExt>,
    ) -> StoreResult<CaptureExpiryReport> {
        let now = self.state.now();
        let cutoff = before(now, days(self.policy.captures_days));
        let mut report = CaptureExpiryReport {
            cutoff: Some(cutoff),
            ..CaptureExpiryReport::default()
        };
        let page_size = self.state.limits().max_list_rows.clamp(1, 500);
        let mut q = ListQuery::new(page_size);
        q.conditions = vec![
            Cond::Eq("kind".into(), ObjectKind::Capture.to_sql()),
            Cond::Lt("created_at".into(), SqlValue::Timestamp(cutoff)),
            Cond::Eq("flagged".into(), SqlValue::Bool(false)),
            Cond::Eq("legal_hold".into(), SqlValue::Bool(false)),
        ];
        let mut listed = 0usize;
        let cases = self.refs(Scope::Any).await?;
        loop {
            let page = self.state.list::<ObjectRecord>(&q).await?;
            for v in page.items {
                listed = listed.saturating_add(1);
                report.examined = report.examined.saturating_add(1);
                let r = &v.record;
                if r.severity.is_some_and(|s| s > Severity::Low) {
                    report.kept_severity += 1;
                    continue;
                }
                if cases.covers(r) {
                    report.kept_case += 1;
                    continue;
                }
                let Ok(sha) = Sha256Digest::parse(&r.sha256) else {
                    report.malformed += 1;
                    continue;
                };
                if let Some(store) = store {
                    match store.delete(&sha).await {
                        Ok(_) => {}
                        Err(StoreError::Forbidden(_)) => {
                            report.kept_locked += 1;
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                    self.purge::<ObjectRecord>(
                        r.id,
                        "objects.expire",
                        serde_json::json!({ "sha256": r.sha256, "size": r.size, "kind": r.kind }),
                    )
                    .await?;
                }
                report.deleted += 1;
                report.bytes_deleted = report
                    .bytes_deleted
                    .saturating_add(u64::try_from(r.size).unwrap_or(0));
            }
            match page.next {
                Some(n) if listed < MAX_RECORDS_PER_RUN => q.after = Some(n),
                Some(_) => {
                    report.more = true;
                    break;
                }
                None => break,
            }
        }
        Ok(report)
    }

    /// What [`Jobs::expire_credentials`], [`Jobs::downsample`] and [`Jobs::expire_captures`]
    /// would delete now, under this policy and with the same evidence spared. Nothing is
    /// deleted. Roll-up rows are aggregates and are not counted.
    pub async fn expiry_preview(&self) -> StoreResult<ExpiryPreview> {
        let p = self.policy;
        let now = self.state.now();
        let held = self.refs(Scope::Retention).await?;
        let credential = || Filter::eq("event_dataset", "rshoney.credential");
        let internal = || {
            Filter::eq(
                "rshoney_decoy_exposure",
                rsh_core::ExposureClass::Internal.as_str(),
            )
        };
        let mut preview = ExpiryPreview::default();
        // The three deletions overlap: each event is counted once, by the first that takes it.
        let mut classes = vec![(p.credentials_days, vec![credential()])];
        let mut others = vec![Filter::negate(credential())];
        if let Some(d) = p.internal_events_days {
            classes.push((d, vec![internal(), Filter::negate(credential())]));
            others.push(Filter::negate(internal()));
        }
        classes.push((p.events_total_days, others));
        for (age, mut filters) in classes {
            let to = before(now, days(age));
            if to <= min_timestamp() {
                continue;
            }
            filters.extend(held.spared());
            let n = self
                .events
                .count_matching(&DeleteRequest {
                    range: TimeRange::new(min_timestamp(), to),
                    filter: Filter::and(filters),
                })
                .await?;
            preview.events = preview.events.saturating_add(n);
        }
        let old = Cond::Lt(
            "observed_at".into(),
            SqlValue::Timestamp(before(now, days(p.credentials_days))),
        );
        let mut records = self
            .state
            .count_rows(CredentialRow::TABLE, std::slice::from_ref(&old), false)
            .await?;
        let sessions: Vec<SqlValue> = held.sessions.iter().map(|s| text(s)).collect();
        for chunk in sessions.chunks(CASES_PER_QUERY) {
            let kept = self
                .state
                .count_rows(
                    CredentialRow::TABLE,
                    &[old.clone(), Cond::In("session_id".into(), chunk.to_vec())],
                    false,
                )
                .await?;
            records = records.saturating_sub(kept);
        }
        preview.credential_records = records;
        if self.objects.get(ObjectKind::Capture).is_some() {
            let captures = self.walk_captures(None).await?;
            preview.captures = captures.deleted;
            preview.more = captures.more;
        }
        Ok(preview)
    }

    /// The object records of the files `refs` covers, each once.
    async fn objects_of(&self, refs: &Held) -> StoreResult<Vec<Versioned<ObjectRecord>>> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for (column, values) in [("sha256", &refs.shas), ("session_id", &refs.sessions)] {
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

    /// Takes the expiry tag (`rsh-retention=expire`) off the stored files that `case`, or with
    /// `None` any case, refers to: a bucket rule cannot see cases. Returns how many tags went.
    pub async fn keep_case_objects(
        &self,
        case: Option<Id<rsh_core::ids::kind::Case>>,
    ) -> StoreResult<u64> {
        let refs = self.refs(case.map_or(Scope::Any, Scope::One)).await?;
        let mut kept = 0u64;
        for v in self.objects_of(&refs).await? {
            let r = &v.record;
            let (Ok(sha), Some(store)) = (Sha256Digest::parse(&r.sha256), self.objects.get(r.kind))
            else {
                continue;
            };
            match store.expirable(&sha).await {
                Ok(true) => {
                    store.set_expirable(&sha, false).await?;
                    kept = kept.saturating_add(1);
                }
                Ok(false) | Err(StoreError::NotFound { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(kept)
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
    async fn refs(&self, scope: Scope) -> StoreResult<Held> {
        let cases = self.cases(scope).await?;
        self.refs_of(cases).await
    }

    /// What `cases` refer to.
    async fn refs_of(&self, cases: BTreeSet<Id<rsh_core::ids::kind::Case>>) -> StoreResult<Held> {
        let cases: Vec<Id<rsh_core::ids::kind::Case>> = cases.into_iter().collect();
        let mut held = Held::default();
        for chunk in cases.chunks(CASES_PER_QUERY) {
            let ids = chunk.iter().map(|c| c.to_sql()).collect();
            let of_cases = vec![Cond::In("case_id".into(), ids)];
            let items = self
                .state
                .list_all::<CaseItem>(of_cases.clone(), MAX_RECORDS_PER_RUN)
                .await?;
            for i in items {
                let i = i.record;
                if let Some(s) = i.sha256 {
                    held.shas.insert(s);
                }
                match i.item_kind {
                    CaseItemKind::Event if i.item_ref.starts_with("h:") => {
                        held.content_keys.insert(i.item_ref);
                    }
                    CaseItemKind::Event => {
                        held.event_ids.insert(i.item_ref);
                    }
                    CaseItemKind::Session => {
                        held.sessions.insert(i.item_ref);
                    }
                    CaseItemKind::Object => {
                        held.shas.insert(i.item_ref);
                    }
                    CaseItemKind::Alert => {
                        if let Ok(id) = i.item_ref.parse() {
                            held.sessions.extend(self.alert_sessions(id).await?);
                        }
                    }
                    CaseItemKind::Actor | CaseItemKind::Indicator | CaseItemKind::Note => {}
                }
            }
            // Alerts linked from the alert: they name the case, no item does. The details
            // keep the identifier as text, and that is where the alert page puts it.
            let linked = self
                .state
                .list_all::<Alert>(of_cases, MAX_RECORDS_PER_RUN)
                .await?;
            let names = chunk
                .iter()
                .map(|c| SqlValue::Text(c.to_string()))
                .collect();
            let described = self
                .state
                .list_all::<AlertDetails>(
                    vec![Cond::In("case_id".into(), names)],
                    MAX_RECORDS_PER_RUN,
                )
                .await?;
            let linked: BTreeSet<_> = linked
                .into_iter()
                .map(|a| a.record.id)
                .chain(described.into_iter().map(|d| d.record.id))
                .collect();
            for alert in linked {
                held.sessions.extend(self.alert_sessions(alert).await?);
            }
        }
        Ok(held)
    }

    /// The sessions of an alert.
    async fn alert_sessions(&self, id: Id<rsh_core::ids::kind::Alert>) -> StoreResult<Vec<String>> {
        let mut out = Vec::new();
        if let Some(d) = self.state.get::<AlertDetails>(id).await? {
            out.extend(d.record.sessions);
        }
        if let Some(a) = self.state.get::<Alert>(id).await? {
            out.extend(a.record.session_id);
        }
        Ok(out)
    }

    /// Executes an erasure request: deletes the events, source roll-up rows, objects,
    /// honeytoken trips and pipeline rows of the request's network, except evidence of cases
    /// under legal hold; rewrites the alert rows, alert details and history snapshots that
    /// name an erased address; stores the report in the request and marks it completed (or
    /// leaves it running when a per-run limit stopped a pass: run it again).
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
        // Events carry IPv4-mapped addresses as IPv4: so must the subject.
        let subject: IpNet = erasure::canonical_network(req.record.subject);
        // Where an earlier run of this request stopped.
        let mut resume: Resume = req
            .record
            .report
            .get("resume")
            .and_then(|v| serde::Deserialize::deserialize(v).ok())
            .unwrap_or_default();
        let request_id = request.to_string();
        let now = self.state.now();
        let held = self.refs(Scope::LegalHold).await?;
        let mut report = ErasureReport {
            subject: subject.to_string(),
            held_event_ids: held.event_ids.len() as u64,
            held_sessions: held.sessions.len() as u64,
            held_content_keys: held.content_keys.len() as u64,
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
        // and by session).
        let mut filters = vec![cidr];
        if !held.event_ids.is_empty() {
            filters.push(Filter::negate(Filter::is_in(
                "event_id",
                held.event_ids.iter().map(String::as_str),
            )));
        }
        if !held.content_keys.is_empty() {
            filters.push(Filter::negate(Filter::is_in(
                crate::events::columns::KEY_COLUMN,
                held.content_keys.iter().map(String::as_str),
            )));
        }
        if !held.sessions.is_empty() {
            filters.push(Filter::negate(Filter::is_in(
                "rshoney_session_id",
                held.sessions.iter().map(String::as_str),
            )));
        }
        report.events_deleted = self
            .events
            .delete(&DeleteRequest {
                // Up to a year ahead: events stamped by a sensor with a wrong clock.
                range: TimeRange::new(
                    min_timestamp(),
                    now.checked_add(days(366))
                        .unwrap_or(now)
                        .min(max_timestamp()),
                ),
                filter: Filter::and(filters),
            })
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
        for v in records {
            let r = &v.record;
            if let Some(ip) = erasure::host_of_net(r.source_ip) {
                known.add(ip, MAX_ERASURE_ADDRESSES as usize);
            }
            let session_held = r
                .session_id
                .as_ref()
                .is_some_and(|s| held.sessions.contains(s));
            if r.legal_hold || held.shas.contains(&r.sha256) || session_held {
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
        let session_held = |s: Option<&str>| s.is_some_and(|s| held.sessions.contains(s));
        let r = self
            .erase_rows::<SessionRow>(
                within.clone(),
                audit,
                &|s: &SessionRow| held.sessions.contains(&s.id.to_string()),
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
                &|v: &VisitRow| v.sessions.iter().any(|s| held.sessions.contains(s)),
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
                &|f: &FindingRow| session_held(f.session_id.as_deref()),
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
                &|c: &CredentialRow| session_held(c.session_id.as_deref()),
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
                &|_| false,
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
        report.addresses_truncated |= known.truncated;
        report.resume = report.more.then_some(resume);

        let mut done = req.record.clone();
        done.report = details(&report);
        if !report.more {
            done.status = ErasureStatus::Completed;
            done.completed_at = Some(now);
        }
        self.state
            .update(self.actor, &done, req.meta.revision)
            .await?;
        self.audit("erasure.execute", "ErasureRequest", &request_id, &report)
            .await?;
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
        let of_case = self.refs(Scope::One(case)).await?;
        let mut others = self.cases(Scope::LegalHold).await?;
        others.remove(&case);
        let others = self.refs_of(others).await?;
        let mut report = LegalHoldReport {
            case: case.to_string(),
            on,
            ..LegalHoldReport::default()
        };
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
            match store.set_legal_hold(&sha, desired).await {
                Ok(()) => report.storage_holds_applied += 1,
                Err(StoreError::NotFound { .. }) => report.storage_missing += 1,
                Err(e) if !e.is_retryable() => {
                    if report.storage_errors.len() < 20 {
                        report.storage_errors.push(e.to_string());
                    }
                }
                Err(e) => return Err(e),
            }
        }
        self.audit("case.legal_hold", "Case", &case.to_string(), &report)
            .await?;
        Ok(report)
    }
}
