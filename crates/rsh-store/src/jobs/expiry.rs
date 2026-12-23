//! Deletion by age, in small steps: one class and one day of events, a batch of credential
//! rows, a page of captures. The caller of a step holds the rules lock ([`super`]) for that
//! step only, and for an event delete until the events store says it is finished.

use std::collections::BTreeSet;
use std::time::Duration;

use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_core::digest::Sha256Digest;
use rsh_core::{ExposureClass, Severity};

use super::{
    CaptureExpiryReport, CredentialExpiryReport, DownsampleReport, ExpiryPreview, Jobs,
    MAX_RECORDS_PER_RUN, RollupPruned, Scope, before, ceil_day, days, erasure, floor_day,
    min_timestamp, text,
};
use crate::error::{StoreError, StoreResult};
use crate::events::{
    DeleteRequest, EventStore, Filter, RefScope, References, Rollup, Spare, TimeRange,
};
use crate::objects::ObjectKind;
use crate::state::model::ObjectRecord;
use crate::state::value::SqlField;
use crate::state::{Cond, CredentialRow, Entity, ListQuery, SqlValue, StateStoreExt};

/// Most days of one class a run goes over.
pub const MAX_DAYS_PER_RUN: usize = 10_000;
/// Credential rows one step looks at.
pub const CREDENTIAL_ROWS_PER_STEP: usize = 1_000;
/// Capture records one step looks at.
pub const CAPTURES_PER_STEP: u32 = 100;
/// How long one capture delete may take.
const CAPTURE_DELETE_TIMEOUT: Duration = Duration::from_secs(30);
/// Capture deletes in a row that do not answer in time end the walk: the store is not there.
const UNANSWERED_DELETES: u32 = 5;
/// Captures that could not be deleted and are named in a report.
const NAMED_FAILURES: usize = 10;
/// How long the jobs below wait for one delete of events before they stop it. A caller that
/// steps itself sets its own bound.
const DELETE_WAIT: Duration = Duration::from_secs(600);

/// A class of events that expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventClass {
    /// Credential attempts, past `credentials_days`.
    Credentials,
    /// Events of internal decoys, past `internal_events_days`.
    Internal,
    /// Every event, past `events_total_days`.
    Everything,
}

impl EventClass {
    /// Every class, in the order a pass takes them.
    pub const ALL: [EventClass; 3] = [
        EventClass::Credentials,
        EventClass::Everything,
        EventClass::Internal,
    ];

    /// Its name in reports.
    pub fn name(self) -> &'static str {
        match self {
            EventClass::Credentials => "credential attempts",
            EventClass::Internal => "internal-decoy events",
            EventClass::Everything => "events past the total period",
        }
    }
}

/// Asked before each delete of a step that sends several: whether to go on.
pub trait StepGate: Send + Sync {
    /// Called just before a delete that may take `needs` to answer. `false` ends the step
    /// there, the walk staying where it was; an error ends the walk.
    fn before_delete(&self, needs: Duration) -> BoxFuture<'_, StoreResult<bool>>;
}

/// The delete of one day of one class, read from the cases and not yet sent.
#[derive(Debug)]
pub struct DayDelete {
    request: DeleteRequest,
    spare: Spare,
    day: Timestamp,
    /// Events it takes.
    pub taken: u64,
    /// Events of its range before it was sent, the spared ones included.
    there: u64,
}

/// Where a walk over the credential rows stands.
#[derive(Debug, Default)]
pub struct CredentialWalk {
    position: erasure::RowPosition,
    examined: usize,
    /// Rows deleted so far.
    pub deleted: u64,
    /// The per-run limit stopped the walk.
    pub more: bool,
    done: bool,
}

impl CredentialWalk {
    /// Whether no step is left.
    pub fn done(&self) -> bool {
        self.done
    }
}

/// Where a walk over the captures stands.
#[derive(Debug, Default)]
pub struct CaptureWalk {
    after: Option<uuid::Uuid>,
    listed: usize,
    done: bool,
    /// Deletes in a row that did not answer in time.
    unanswered: u32,
    /// What it did so far.
    pub report: CaptureExpiryReport,
}

impl CaptureWalk {
    /// Whether no step is left.
    pub fn done(&self) -> bool {
        self.done
    }

    /// Counts the capture `sha256` as one that stays for now, and why.
    fn failed(&mut self, sha256: &str, why: &dyn std::fmt::Display) {
        self.report.failed = self.report.failed.saturating_add(1);
        if self.report.failures.len() < NAMED_FAILURES {
            let why = format!("capture {sha256} not deleted: {why}");
            self.report.failures.push(why);
        }
    }
}

/// Waits until no delete of events can remove a row any more. One that is refused, or any left
/// after `limit`, is stopped, what it was doing is waited for, and the answer says so.
async fn finished(events: &dyn EventStore, limit: Duration) -> StoreResult<()> {
    let deadline = tokio::time::Instant::now() + limit;
    let mut pause = Duration::from_millis(20);
    let mut stopped = None;
    while events.pending_deletes().await? > 0 {
        if stopped.is_none() {
            let why = match events.delete_refusal().await? {
                Some(why) => Some(format!("a delete was refused and was stopped: {why}")),
                None => (tokio::time::Instant::now() >= deadline)
                    .then(|| format!("a delete did not finish within {limit:?} and was stopped")),
            };
            if why.is_some() {
                events.cancel_deletes().await?;
                stopped = why;
            }
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(Duration::from_millis(500));
    }
    match stopped {
        Some(why) => Err(StoreError::Unavailable(why)),
        None => Ok(()),
    }
}

fn credential() -> Filter {
    Filter::eq("event_dataset", "rshoney.credential")
}

fn internal() -> Filter {
    Filter::eq("rshoney_decoy_exposure", ExposureClass::Internal.as_str())
}

impl Jobs<'_> {
    /// The delete of `class` under this policy, with a filter that takes each event in one
    /// class only; `None` when the class has no period or nothing can be that old.
    fn class_delete(&self, class: EventClass, apart: bool) -> Option<DeleteRequest> {
        let p = self.policy;
        let (age, filter) = match class {
            EventClass::Credentials => (p.credentials_days, credential()),
            EventClass::Internal => {
                let mut filters = vec![internal()];
                if apart {
                    filters.push(Filter::negate(credential()));
                }
                (p.internal_events_days?, Filter::and(filters))
            }
            EventClass::Everything => {
                let mut filters = Vec::new();
                if apart {
                    filters.push(Filter::negate(credential()));
                    if p.internal_events_days.is_some() {
                        filters.push(Filter::negate(internal()));
                    }
                }
                let filter = if filters.is_empty() {
                    Filter::All
                } else {
                    Filter::and(filters)
                };
                (p.events_total_days, filter)
            }
        };
        let to = before(self.state.now(), days(age));
        (to > min_timestamp()).then(|| DeleteRequest {
            range: TimeRange::new(min_timestamp(), to),
            filter,
        })
    }

    /// Writes what the cases refer to where the deletes read it (the set of `scope`), and says
    /// what a delete sent now spares: that set, and whatever is protected from here on.
    async fn spare(&self, scope: RefScope) -> StoreResult<Spare> {
        // The mark first: a case recorded while the cases are read is spared by it.
        let since = self.events.reference_mark().await?;
        let held = self.refs(Scope::Retention).await?;
        self.events.set_references(&scope, &held.references).await?;
        Ok(Spare { scope, since })
    }

    /// Protects what `case` refers to from every delete of events from now on, those already
    /// sent and not yet run included.
    pub async fn protect_case(
        &self,
        case: rsh_core::ids::Id<rsh_core::ids::kind::Case>,
    ) -> StoreResult<()> {
        let held = self.case_protection(case).await?;
        if held.is_empty() {
            return Ok(());
        }
        self.events.add_protected(&held).await
    }

    /// What [`Jobs::protect_case`] protects, for a caller that says which half of it failed.
    pub async fn case_protection(
        &self,
        case: rsh_core::ids::Id<rsh_core::ids::kind::Case>,
    ) -> StoreResult<References> {
        Ok(self.refs(Scope::One(case)).await?.references)
    }

    /// The days that hold events of `class` to delete, oldest first. Reads the cases; deletes
    /// nothing.
    pub async fn expired_days(&self, class: EventClass) -> StoreResult<Vec<Timestamp>> {
        let Some(req) = self.class_delete(class, false) else {
            return Ok(Vec::new());
        };
        let spare = self.spare(RefScope::Retention).await?;
        self.events
            .days_sparing(&req, &spare, MAX_DAYS_PER_RUN)
            .await
    }

    /// The first half of one step: reads what the cases refer to and says what to delete of
    /// `class` in the day starting at `day`; `None` when there is nothing. Deletes nothing.
    pub async fn plan_expired_day(
        &self,
        class: EventClass,
        day: Timestamp,
    ) -> StoreResult<Option<DayDelete>> {
        let Some(mut req) = self.class_delete(class, false) else {
            return Ok(None);
        };
        let next = day.checked_add(Duration::from_secs(86_400)).unwrap_or(day);
        req.range = TimeRange::new(day.max(req.range.from), next.min(req.range.to));
        if req.range.from >= req.range.to {
            return Ok(None);
        }
        let spare = self.spare(RefScope::Retention).await?;
        let taken = self.events.count_sparing(&req, &spare).await?;
        if taken == 0 {
            return Ok(None);
        }
        let there = self.events.count_matching(&req).await?;
        Ok(Some(DayDelete {
            request: req,
            spare,
            day,
            taken,
            there,
        }))
    }

    /// Sends what was planned. It does not wait: the step is over when
    /// [`EventStore::pending_deletes`] answers zero, whatever this call answered.
    pub async fn send_day_delete(&self, planned: &DayDelete) -> StoreResult<()> {
        self.events
            .start_delete(&planned.request, &planned.spare, planned.day)
            .await
    }

    /// How many events went since the delete was planned, whether it finished or was
    /// stopped part way.
    pub async fn gone_of(&self, planned: &DayDelete) -> StoreResult<u64> {
        let left = self.events.count_matching(&planned.request).await?;
        Ok(planned.there.saturating_sub(left).min(planned.taken))
    }

    /// One step: plans the delete of the events of `class` of the day starting at `day` and
    /// sends it; how many it takes. It does not wait (see [`Jobs::send_day_delete`]).
    pub async fn delete_expired_day(&self, class: EventClass, day: Timestamp) -> StoreResult<u64> {
        let Some(planned) = self.plan_expired_day(class, day).await? else {
            return Ok(0);
        };
        self.send_day_delete(&planned).await?;
        Ok(planned.taken)
    }

    /// Every step of `class`, one after the other.
    async fn delete_expired(&self, class: EventClass) -> StoreResult<u64> {
        let mut deleted = 0u64;
        for day in self.expired_days(class).await? {
            deleted = deleted.saturating_add(self.delete_expired_day(class, day).await?);
            finished(self.events, DELETE_WAIT).await?;
        }
        Ok(deleted)
    }

    /// The credential roll-up of attempts older than `credentials_days`: counts per secret.
    pub async fn prune_credential_rollup(&self) -> StoreResult<()> {
        let cutoff = before(self.state.now(), days(self.policy.credentials_days));
        self.events
            .delete_rollup_rows(Rollup::CredentialDaily, Some(cutoff), None)
            .await
    }

    /// One step over the credential rows older than `credentials_days`: deletes those of no
    /// protected case.
    pub async fn expire_credential_rows(&self, walk: &mut CredentialWalk) -> StoreResult<()> {
        let cutoff = before(self.state.now(), days(self.policy.credentials_days));
        let held = self.refs(Scope::Retention).await?;
        let mut ignored = erasure::Known::default();
        let mut position = walk.position.clone();
        let rows = self
            .erase_rows::<CredentialRow>(
                vec![Cond::Lt("observed_at".into(), SqlValue::Timestamp(cutoff))],
                ("expire", "EventStore", "credentials"),
                &|r| {
                    r.session_id
                        .as_ref()
                        .is_some_and(|s| held.references.sessions.contains(s))
                },
                &|_| None,
                &mut ignored,
                (&mut position, CREDENTIAL_ROWS_PER_STEP),
            )
            .await?;
        walk.position = position;
        walk.deleted = walk.deleted.saturating_add(rows.deleted);
        walk.examined = walk.examined.saturating_add(CREDENTIAL_ROWS_PER_STEP);
        walk.more = rows.more && walk.examined >= MAX_RECORDS_PER_RUN;
        walk.done = !rows.more || walk.more;
        Ok(())
    }

    /// Deletes credential-attempt events, per-secret roll-up rows and credential rows older
    /// than `credentials_days`, except the evidence of protected cases. The user-name roll-up is
    /// not touched: user names stay in aggregate.
    pub async fn expire_credentials(&self) -> StoreResult<CredentialExpiryReport> {
        let cutoff = before(self.state.now(), days(self.policy.credentials_days));
        let events_deleted = self.delete_expired(EventClass::Credentials).await?;
        self.prune_credential_rollup().await?;
        let mut walk = CredentialWalk::default();
        while !walk.done() {
            self.expire_credential_rows(&mut walk).await?;
        }
        let report = CredentialExpiryReport {
            cutoff,
            events_deleted,
            records_deleted: walk.deleted,
            more: walk.more,
        };
        self.record_credential_expiry(&report).await?;
        Ok(report)
    }

    /// The audit record of a run over the credential attempts.
    pub async fn record_credential_expiry(
        &self,
        report: &CredentialExpiryReport,
    ) -> StoreResult<()> {
        self.audit("retention.credentials", "EventStore", "credentials", report)
            .await
    }

    /// Rebuilds the roll-ups of the `days_back` whole days that ended `downsample_lag_hours`
    /// ago (never days old enough to have lost credential events).
    pub async fn rebuild_settled_rollups(&self, days_back: u32) -> StoreResult<Option<TimeRange>> {
        let p = self.policy;
        let now = self.state.now();
        let lag = Duration::from_secs(u64::from(p.downsample_lag_hours) * 3_600);
        let end = floor_day(before(now, lag));
        let earliest = ceil_day(before(now, days(p.credentials_days)));
        let start = before(end, days(days_back)).max(earliest);
        if days_back == 0 || start >= end {
            return Ok(None);
        }
        let range = TimeRange::new(start, end);
        self.events.rebuild_rollups(&range).await?;
        Ok(Some(range))
    }

    /// Prunes the roll-ups past their retention (aggregates: no case refers to a row of one).
    pub async fn prune_rollups(&self) -> StoreResult<Vec<RollupPruned>> {
        let now = self.state.now();
        let mut pruned = Vec::new();
        for r in Rollup::ALL {
            let spec = r.spec();
            if let Some(d) = spec.retention.days(self.policy) {
                let cut = before(now, days(d));
                self.events.delete_rollup_rows(r, Some(cut), None).await?;
                pruned.push(RollupPruned {
                    rollup: spec.suffix,
                    before: cut,
                });
            }
        }
        Ok(pruned)
    }

    /// Rebuilds the roll-ups of settled days, deletes raw events past their retention and
    /// prunes roll-ups past theirs.
    pub async fn downsample(&self, days_back: u32) -> StoreResult<DownsampleReport> {
        let rebuilt = self.rebuild_settled_rollups(days_back).await?;
        let events_expired = self.delete_expired(EventClass::Everything).await?;
        let internal_events_expired = self.delete_expired(EventClass::Internal).await?;
        let report = DownsampleReport {
            rebuilt,
            events_expired,
            internal_events_expired,
            rollups_pruned: self.prune_rollups().await?,
        };
        self.record_downsample(&report).await?;
        Ok(report)
    }

    /// The audit record of a run over the events and the roll-ups.
    pub async fn record_downsample(&self, report: &DownsampleReport) -> StoreResult<()> {
        self.audit("retention.downsample", "EventStore", "events", report)
            .await
    }

    /// A walk over the captures older than `captures_days`, for
    /// [`Jobs::expire_captures_step`].
    pub fn capture_walk(&self) -> CaptureWalk {
        CaptureWalk {
            report: CaptureExpiryReport {
                cutoff: Some(before(self.state.now(), days(self.policy.captures_days))),
                ..CaptureExpiryReport::default()
            },
            ..CaptureWalk::default()
        }
    }

    /// One step: a page of captures past their period, of which those not flagged, not on
    /// legal hold, referred to by no case and not above low severity go: the object first,
    /// then its record (a failure between the two is finished by the next run). Counts them
    /// only when `count_only`. `gate` is asked before each delete.
    pub async fn expire_captures_step(
        &self,
        walk: &mut CaptureWalk,
        count_only: bool,
        gate: Option<&dyn StepGate>,
    ) -> StoreResult<()> {
        let store = self
            .objects
            .get(ObjectKind::Capture)
            .ok_or_else(|| StoreError::invalid("no object store for captures"))?;
        let cutoff = walk.report.cutoff.unwrap_or_else(min_timestamp);
        let page_size = self
            .state
            .limits()
            .max_list_rows
            .clamp(1, CAPTURES_PER_STEP);
        let mut q = ListQuery::new(page_size);
        q.conditions = vec![
            Cond::Eq("kind".into(), ObjectKind::Capture.to_sql()),
            Cond::Lt("created_at".into(), SqlValue::Timestamp(cutoff)),
            Cond::Eq("flagged".into(), SqlValue::Bool(false)),
            Cond::Eq("legal_hold".into(), SqlValue::Bool(false)),
        ];
        q.after = walk.after;
        let cases = self.refs(Scope::Any).await?;
        let page = self.state.list::<ObjectRecord>(&q).await?;
        let (listed, at_start) = (walk.listed, walk.report.clone());
        for v in page.items {
            walk.listed = walk.listed.saturating_add(1);
            walk.report.examined = walk.report.examined.saturating_add(1);
            let r = &v.record;
            if r.severity.is_some_and(|s| s > Severity::Low) {
                walk.report.kept_severity += 1;
                continue;
            }
            if cases.covers(r) {
                walk.report.kept_case += 1;
                continue;
            }
            let Ok(sha) = Sha256Digest::parse(&r.sha256) else {
                walk.report.malformed += 1;
                continue;
            };
            if !count_only {
                if let Some(gate) = gate
                    && !gate.before_delete(CAPTURE_DELETE_TIMEOUT).await?
                {
                    // The same page again next time. What was deleted is no longer in it;
                    // what was kept is counted then.
                    let (deleted, bytes_deleted) = (walk.report.deleted, walk.report.bytes_deleted);
                    let examined = at_start.examined.saturating_add(deleted - at_start.deleted);
                    walk.listed = listed;
                    walk.report = CaptureExpiryReport {
                        examined,
                        deleted,
                        bytes_deleted,
                        ..at_start
                    };
                    return Ok(());
                }
                match tokio::time::timeout(CAPTURE_DELETE_TIMEOUT, store.delete(&sha)).await {
                    Err(_) => {
                        walk.failed(&r.sha256, &"the delete did not finish in time");
                        walk.unanswered += 1;
                        if walk.unanswered >= UNANSWERED_DELETES {
                            return Err(StoreError::Unavailable(
                                "the capture store does not answer deletes".into(),
                            ));
                        }
                        continue;
                    }
                    Ok(Ok(_)) => walk.unanswered = 0,
                    Ok(Err(StoreError::Forbidden(_))) => {
                        walk.report.kept_locked += 1;
                        continue;
                    }
                    Ok(Err(e)) => {
                        walk.failed(&r.sha256, &e);
                        continue;
                    }
                }
                let purged = self
                    .purge::<ObjectRecord>(
                        r.id,
                        "objects.expire",
                        serde_json::json!({ "sha256": r.sha256, "size": r.size, "kind": r.kind }),
                    )
                    .await;
                if let Err(e) = purged {
                    walk.failed(&r.sha256, &e);
                    continue;
                }
            }
            walk.report.deleted += 1;
            walk.report.bytes_deleted = walk
                .report
                .bytes_deleted
                .saturating_add(u64::try_from(r.size).unwrap_or(0));
        }
        match page.next {
            Some(n) if walk.listed < MAX_RECORDS_PER_RUN => walk.after = Some(n),
            Some(_) => {
                walk.report.more = true;
                walk.done = true;
            }
            None => walk.done = true,
        }
        Ok(())
    }

    /// Deletes captures older than `captures_days` that are not flagged, not on legal hold,
    /// not referred to by a case and not above low severity.
    pub async fn expire_captures(&self) -> StoreResult<CaptureExpiryReport> {
        let mut walk = self.capture_walk();
        while !walk.done() {
            self.expire_captures_step(&mut walk, false, None).await?;
        }
        self.record_capture_expiry(&walk.report).await?;
        Ok(walk.report)
    }

    /// The audit record of a run over the captures.
    pub async fn record_capture_expiry(&self, report: &CaptureExpiryReport) -> StoreResult<()> {
        self.audit("retention.captures", "ObjectStore", "captures", report)
            .await
    }

    /// What [`Jobs::expire_credentials`], [`Jobs::downsample`] and [`Jobs::expire_captures`]
    /// would delete now, under this policy and with the same evidence spared. Nothing is
    /// deleted. Roll-up rows are aggregates and are not counted.
    pub async fn expiry_preview(&self) -> StoreResult<ExpiryPreview> {
        self.expiry_preview_keeping(&BTreeSet::new()).await
    }

    /// [`Jobs::expiry_preview`] with the sessions that are flagged, whose recordings stay.
    pub async fn expiry_preview_keeping(
        &self,
        flagged: &BTreeSet<String>,
    ) -> StoreResult<ExpiryPreview> {
        let p = self.policy;
        let now = self.state.now();
        // A set of its own: a count never changes what a delete under way reads.
        let spare = self.spare(RefScope::Preview).await?;
        let mut preview = ExpiryPreview::default();
        for class in EventClass::ALL {
            let Some(req) = self.class_delete(class, true) else {
                continue;
            };
            let n = self.events.count_sparing(&req, &spare).await?;
            preview.events = preview.events.saturating_add(n);
        }
        let held = self.refs(Scope::Retention).await?;
        let old = Cond::Lt(
            "observed_at".into(),
            SqlValue::Timestamp(before(now, days(p.credentials_days))),
        );
        let mut records = self
            .state
            .count_rows(CredentialRow::TABLE, std::slice::from_ref(&old), false)
            .await?;
        let sessions: Vec<SqlValue> = held.references.sessions.iter().map(|s| text(s)).collect();
        for chunk in sessions.chunks(super::CASES_PER_QUERY) {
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
            let mut walk = self.capture_walk();
            while !walk.done() {
                self.expire_captures_step(&mut walk, true, None).await?;
            }
            preview.captures = walk.report.deleted;
            preview.more = walk.report.more;
            if self.objects.manifests().is_some() {
                let mut walk = self.recording_walk();
                while !walk.done() {
                    self.expire_recordings_step(&mut walk, true, flagged, None)
                        .await?;
                }
                preview.captures = preview.captures.saturating_add(walk.report.deleted);
                preview.more |= walk.report.more;
            }
        }
        Ok(preview)
    }
}
