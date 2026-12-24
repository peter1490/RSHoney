//! Recordings: the sessions' stored objects in the captures bucket. They are content
//! addressed, so two sessions that sent the same bytes share one object, and a row of one
//! session cannot say whether an object is needed.
//!
//! * **Registration** ([`register_recording`]): the workers write one [`RecordingRow`] from
//!   the last event of a session, which carries the digest of its manifest. Nothing else.
//! * **Listing**: a pass reads the manifest (bounded, its digest checked, its session checked)
//!   and writes a [`RecordingObjectRow`] for each object it names. A manifest that is not
//!   there yet is tried again with growing pauses; after [`UNREADABLE_AFTER`] the recording is
//!   unreadable, which is counted, and it is tried again once a day.
//! * **Expiry**: a listed recording older than the captures period goes, unless a case refers
//!   to its session, it is flagged, or an alert above low severity is on it, as of now. An
//!   object of it is deleted only when **all** of these hold, else it stays:
//!   no other recording names it (as an object or as its manifest), no `objects` row has it,
//!   no case names it, it was written after registration began, and nothing offered it to the
//!   store for [`UPLOAD_GRACE`] (a session that is running, or not yet known, may have been
//!   told that the bytes are stored). No object is deleted at all while a recording older than
//!   [`LISTING_PATIENCE`] has not been listed: it may name anything.
//! * **Holds** and **erasures** use the same rows; an erasure needs no age.
//!
//! Whatever is not certain stays and is counted.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use futures::StreamExt as _;
use ipnet::IpNet;
use rsh_core::Severity;
use rsh_core::Timestamp;
use rsh_core::digest::Sha256Digest;
use rsh_core::ids::{Id, kind::Session};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

mod register;

use register::Registration;

use super::names::Names;
use super::{Held, Jobs, MAX_RECORDS_PER_RUN, Scope, Sink, StepGate, before, days, min_timestamp};
use crate::error::{StoreError, StoreResult};
use crate::events::RefKind;
use crate::objects::{ObjectKind, ObjectStoreExt};
use crate::state::model::{Alert, ObjectRecord, Setting, kind as model};
use crate::state::value::SqlField;
use crate::state::{
    AlertDetails, AuditInput, ChangeSet, Cond, Entity, ListQuery, Op, RecordingObjectRow,
    RecordingRow, RecordingStatus, SessionRow, SqlValue, StateStore, StateStoreExt, Versioned,
};

/// Recordings one expiry step looks at.
pub const RECORDINGS_PER_STEP: u32 = 100;
/// Objects one expiry step looks at or deletes, whatever the recordings hold: the caller's
/// lock is let go in between.
pub const OBJECTS_PER_STEP: usize = 1_000;
/// Recordings one listing step reads the manifests of.
pub const LISTINGS_PER_STEP: u32 = 100;
/// Largest manifest read (the recorder's own limit on what it reads).
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
/// Most objects one manifest may name.
pub const MAX_MANIFEST_OBJECTS: usize = 10_000;
/// How long a recording may be known without being listed before every object deletion stops.
pub const LISTING_PATIENCE: Duration = Duration::from_secs(86_400);
/// After this long without its manifest a recording is unreadable.
pub const UNREADABLE_AFTER: Duration = Duration::from_secs(7 * 86_400);
/// How long an object stays after it was written or offered again, whoever names it.
pub const UPLOAD_GRACE: Duration = Duration::from_secs(7 * 86_400);
/// How long a delete of one object may take.
const DELETE_TIMEOUT: Duration = Duration::from_secs(30);
/// Deletes in a row that do not answer end the walk: the store is not there.
const UNANSWERED_DELETES: u32 = 5;
/// The longest pause between two looks for a manifest not yet there.
const LONGEST_PAUSE: Duration = Duration::from_secs(3600);
/// How soon a recording that is kept for now is looked at again.
const KEPT_AGAIN: Duration = Duration::from_secs(86_400);
/// Sessions named by alerts above low severity that a walk holds; more and it deletes nothing.
const MAX_ALERT_NAMED: usize = 500_000;
/// Stored-file records of one digest looked at; more and the object is kept.
const ROWS_PER_DIGEST: u32 = 8;
/// Listing steps an erasure takes before it removes anything.
const MAX_ERASURE_LISTINGS: usize = 100;
/// Alerts changed this long before the last look are read again (clocks differ).
const UPDATE_SLACK: Duration = Duration::from_secs(300);
/// Values of one `In` condition.
const CHUNK: usize = 500;
/// The audit record of a recording a pass removed.
const REMOVED: &str = "retention.recordings.removed";
/// Failures and unlisted recordings named in a report.
const NAMED: usize = 10;
/// The settings key of the time registration began.
const SINCE_KEY: &str = "retention/recordings_since";

/// What the manifest of a recording names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// The session it records.
    pub session_id: String,
    /// The objects it names, the manifest itself not included.
    pub objects: Vec<Sha256Digest>,
}

/// Reads a stored manifest. It is attacker-influenced input: the reader must not panic, and
/// takes nothing from it but the digests.
pub trait ManifestReader: Send + Sync {
    /// What `manifest` names, or why it cannot be read.
    fn read(&self, manifest: &[u8]) -> Result<Manifest, String>;
}

/// A recording, from the last event of its session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewRecording {
    /// Session.
    pub session_id: String,
    /// Summary of an aggregate of datagrams.
    pub aggregate: bool,
    /// Digest of its sealed manifest, hexadecimal.
    pub manifest_sha256: String,
    /// Time of the last event.
    pub last_event: Timestamp,
    /// Source address.
    pub source_ip: Option<IpAddr>,
    /// The farm node says it marks the bytes it offers to the store again
    /// ([`ObjectStoreExt::seen_again`]).
    pub marks_reoffers: bool,
}

fn derived_id<K: rsh_core::ids::IdKind>(at: Timestamp, key: &str) -> StoreResult<Id<K>> {
    let digest = Sha256::digest(key.as_bytes());
    let mut random = [0u8; 10];
    for (r, d) in random.iter_mut().zip(digest.iter()) {
        *r = *d;
    }
    let ms = u64::try_from(at.unix_nanos() / 1_000_000).unwrap_or(0) & 0xFFFF_FFFF_FFFF;
    let uuid = uuid::Builder::from_unix_timestamp_millis(ms, &random).into_uuid();
    Id::from_uuid(uuid).map_err(|e| StoreError::invalid(format!("identifier: {e}")))
}

/// Inserts a row without an audit record (these rows are bookkeeping; what a pass deletes is
/// audited). `false` when an equal one is there.
async fn insert<E: Entity>(state: &dyn StateStore, actor: &str, rows: &[E]) -> StoreResult<bool> {
    let mut cs = ChangeSet::new(actor);
    for r in rows {
        cs = cs.op(Op::Insert {
            table: E::TABLE,
            id: r.id().uuid(),
            values: r.to_row(),
        });
    }
    match state.apply(&cs).await {
        Ok(_) => Ok(true),
        Err(StoreError::Constraint(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// When registration began: the time of the first registration or pass. An object written
/// before it may belong to a session that was never registered, so no job deletes it.
pub async fn recordings_since(state: &dyn StateStore, actor: &str) -> StoreResult<Timestamp> {
    let id: Id<model::Setting> = derived_id(Timestamp::UNIX_EPOCH, SINCE_KEY)?;
    for _ in 0..2 {
        if let Some(row) = state.get::<Setting>(id).await? {
            return serde_json::from_value::<Timestamp>(row.record.value)
                .map_err(|e| StoreError::invalid(format!("{SINCE_KEY}: {e}")));
        }
        let now = state.now();
        let row = Setting {
            id,
            key: SINCE_KEY.to_owned(),
            value: serde_json::to_value(now).unwrap_or(serde_json::Value::Null),
        };
        if insert(state, actor, std::slice::from_ref(&row)).await? {
            return Ok(now);
        }
    }
    Err(StoreError::Unavailable(
        "the start of registration could not be written".into(),
    ))
}

/// Writes the row of a recording. A redelivery writes nothing. `false` when nothing was
/// written: a redelivery, or a record that names no manifest or session.
pub async fn register_recording(
    state: &dyn StateStore,
    actor: &str,
    new: &NewRecording,
) -> StoreResult<bool> {
    if new.session_id.is_empty()
        || new.session_id.len() > 128
        || Sha256Digest::parse(&new.manifest_sha256).is_err()
    {
        return Ok(false);
    }
    register(state, actor, new, false).await
}

/// [`register_recording`], or the same from a session's row.
async fn register(
    state: &dyn StateStore,
    actor: &str,
    new: &NewRecording,
    from_session: bool,
) -> StoreResult<bool> {
    recordings_since(state, actor).await?;
    let key = format!("recording:{}:{}", new.session_id, new.manifest_sha256);
    let row = RecordingRow {
        id: derived_id(new.last_event, &key)?,
        session_id: new.session_id.clone(),
        aggregate: new.aggregate,
        manifest_sha256: new.manifest_sha256.to_ascii_lowercase(),
        last_event: new.last_event,
        source_ip: new.source_ip.map(IpNet::from),
        status: RecordingStatus::Registered,
        tries: 0,
        next_try: state.now(),
        from_session,
        marks_reoffers: new.marks_reoffers,
    };
    insert(state, actor, std::slice::from_ref(&row)).await
}

/// A manifest that was not read, and, when the store has its bytes, everything in them that
/// looks like a digest. Those are recorded as names of the recording so that nothing it may
/// hold is deleted (a newer farm may write a format this build cannot read); an unread
/// recording never deletes what it names.
struct Unread {
    why: String,
    may_name: Vec<Sha256Digest>,
}

impl From<String> for Unread {
    fn from(why: String) -> Self {
        Self {
            why,
            may_name: Vec::new(),
        }
    }
}

impl From<&str> for Unread {
    fn from(why: &str) -> Self {
        why.to_owned().into()
    }
}

/// Every run of exactly 64 hexadecimal digits in `bytes`, at most [`MAX_MANIFEST_OBJECTS`].
fn digest_shaped(bytes: &[u8]) -> Vec<Sha256Digest> {
    let mut out = BTreeSet::new();
    for run in bytes.split(|b| !b.is_ascii_hexdigit()) {
        if run.len() != 64 {
            continue;
        }
        let digest = std::str::from_utf8(run)
            .ok()
            .and_then(|s| Sha256Digest::parse(&s.to_ascii_lowercase()).ok());
        out.extend(digest);
        if out.len() >= MAX_MANIFEST_OBJECTS {
            break;
        }
    }
    out.into_iter().collect()
}

/// Where a walk over the recordings to list stands.
#[derive(Debug, Default)]
pub struct ListingWalk {
    after: Option<Uuid>,
    examined: usize,
    done: bool,
    registration: Registration,
    followed: BTreeSet<String>,
    /// Recordings listed.
    pub listed: u64,
    /// Looked at and not yet there.
    pub waiting: u64,
    /// Given up on for now.
    pub unreadable: u64,
    /// The per-run limit stopped the walk.
    pub more: bool,
}

impl ListingWalk {
    /// Whether no step is left.
    pub fn done(&self) -> bool {
        self.done
    }

    /// Sessions whose recording is registered from their row like those of cases: the ones
    /// an analyst follows.
    pub fn follow(&mut self, sessions: BTreeSet<String>) {
        self.followed = sessions;
    }

    /// Sessions of cases, followed or above low severity that were recorded and whose
    /// recording cannot be told: how many, and the first few.
    pub fn unknown(&self) -> (usize, Vec<&str>) {
        let named = self.registration.unknown.iter().take(NAMED);
        (
            self.registration.unknown.len(),
            named.map(String::as_str).collect(),
        )
    }
}

/// What an expiry of recordings did, or would do.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingExpiryReport {
    /// Recordings whose last event is before this were candidates.
    pub cutoff: Option<Timestamp>,
    /// Candidates examined.
    pub examined: u64,
    /// Recordings removed (or that would be).
    pub deleted: u64,
    /// Objects removed.
    pub objects_deleted: u64,
    /// Bytes freed.
    pub bytes_deleted: u64,
    /// Unreadable recordings past the period whose rows were dropped (their objects stay).
    pub unreadable_dropped: u64,
    /// Kept: a case refers to the session.
    pub kept_case: u64,
    /// Kept: flagged.
    pub kept_flagged: u64,
    /// Kept: an alert above low severity.
    pub kept_severity: u64,
    /// Kept: it could not be told whether an alert above low severity holds the session.
    pub kept_unsure: u64,
    /// Kept for now: an object was written or offered again lately, or refused deletion.
    pub deferred: u64,
    /// Objects left because another recording, a case or a stored-file record names them.
    pub objects_shared: u64,
    /// Objects left because they were written before registration began.
    pub objects_from_before: u64,
    /// Recordings older than [`LISTING_PATIENCE`] not yet listed: no object is deleted.
    pub blocked_by: u64,
    /// Recent recordings of farm nodes that mark no re-offer: no object is deleted.
    pub unmarked: u64,
    /// Deletes that failed; the next run tries them again.
    pub failed: u64,
    /// Which and why, the first few.
    pub failures: Vec<String>,
    /// The per-run limit stopped the walk.
    pub more: bool,
}

/// Which pages of an expiry walk are under way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    /// Registering what only the rows of protected sessions name.
    #[default]
    Register,
    Listed,
    Unreadable,
}

/// Where a walk over the expired recordings stands.
#[derive(Debug, Default)]
pub struct RecordingWalk {
    phase: Phase,
    after: Option<Uuid>,
    examined: usize,
    done: bool,
    unanswered: u32,
    since: Option<Timestamp>,
    started: bool,
    alerts: AlertNames,
    kept: BTreeSet<String>,
    registration: Registration,
    progress: Progress,
    /// What it did so far.
    pub report: RecordingExpiryReport,
}

impl RecordingWalk {
    /// Whether no step is left.
    pub fn done(&self) -> bool {
        self.done
    }

    /// Objects no recording may take with it: what the caller keeps in the same bucket, such
    /// as the archives it built (a session may have recorded the same bytes).
    pub fn keep(&mut self, objects: BTreeSet<String>) {
        self.kept.extend(objects);
    }

    fn failed(&mut self, what: &str, why: &dyn std::fmt::Display) {
        self.report.failed = self.report.failed.saturating_add(1);
        if self.report.failures.len() < NAMED {
            self.report
                .failures
                .push(format!("{what} not deleted: {why}"));
        }
    }
}

/// The sessions that alerts above low severity name, read once a walk and then only where an
/// alert changed. An alert raised long after a session still counts for it.
#[derive(Debug, Default)]
struct AlertNames {
    /// Alerts last seen from this time on are in `named`.
    from: Option<Timestamp>,
    /// When `named` was last brought up to date.
    read_at: Option<Timestamp>,
    named: BTreeSet<String>,
    /// More than can be held: nothing can be concluded.
    overflow: bool,
}

/// What the sessions of a page may be kept for.
#[derive(Default)]
struct Kept {
    severity: BTreeSet<String>,
    flagged: BTreeSet<String>,
    unsure: BTreeSet<String>,
}

/// How the objects of one recording are deleted.
struct Removal<'r> {
    /// What the cases that stop this removal refer to.
    held: &'r Names<'r>,
    /// Objects the caller keeps for itself.
    kept: &'r BTreeSet<String>,
    since: Timestamp,
    /// Expiry by age keeps what was written lately; an erasure only what was offered again.
    age_grace: bool,
    /// Every version, as an erasure does.
    purge: bool,
    /// What the audit record of a removed recording is called.
    action: &'static str,
}

/// How the removal of one recording ended.
enum Removed {
    /// Its objects are dealt with and its rows gone.
    Done,
    /// Something of it stays for now; the rows stay.
    Later,
    /// The step ends here: a protection waits, or its share of objects is used.
    Yield,
}

/// Where the removal of one recording stands, when a step did not finish it. Every object is
/// looked at before the first is deleted, so that a recording something keeps for now is left
/// whole.
#[derive(Debug, Default)]
struct Progress {
    recording: String,
    /// All have been looked at: deleting.
    deleting: bool,
    /// The last object of this round dealt with.
    after: Option<String>,
    /// Something of it stays for now.
    later: bool,
    /// Objects removed so far.
    objects: u64,
}

/// What is to happen to one object of a recording.
enum Verdict {
    /// Something else names it, or the caller keeps it.
    Shared,
    /// Written before registration began.
    FromBefore,
    /// Not in the store.
    Absent,
    /// Written or offered again lately.
    Later,
    /// Nothing needs it; its size.
    Delete(u64),
}

/// The counts of a removal.
#[derive(Debug, Default)]
struct Counted {
    objects: u64,
    bytes: u64,
    shared: u64,
    from_before: u64,
    failure: Option<String>,
    unanswered: bool,
}

/// What a legal hold on the recordings of some sessions did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecordingHold {
    /// Object-lock holds set or lifted.
    pub applied: u64,
    /// Objects absent from the store.
    pub missing: u64,
    /// Object-store errors (a bucket without object lock, say).
    pub errors: Vec<String>,
    /// Recordings whose manifest has not arrived: their objects are not marked.
    pub unlisted: u64,
    /// Recordings that cannot be read: their objects are not marked.
    pub unreadable: u64,
    /// Sessions that were recorded and whose recording cannot be told.
    pub unknown: u64,
    /// The sessions of the three counts above, the first few.
    pub uncovered: Vec<String>,
}

/// What an erasure did to the recordings of a network.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RecordingErasure {
    /// Recordings removed.
    pub deleted: u64,
    /// Kept as evidence under legal hold.
    pub held: u64,
    /// Not listed, so their objects are not known.
    pub unlisted: u64,
    /// Objects removed.
    pub objects_deleted: u64,
    /// Objects left because something else names them or may.
    pub objects_kept: u64,
    /// Run the request again.
    pub more: bool,
}

/// Where a count of the objects that nothing names stands.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnnamedWalk {
    /// The last object looked at, hexadecimal.
    pub after: Option<String>,
    /// Objects named by nothing.
    pub objects: u64,
    /// Their bytes.
    pub bytes: u64,
    /// The bucket has been walked to its end.
    pub done: bool,
}

fn severities_above_low() -> Vec<SqlValue> {
    [Severity::Medium, Severity::High, Severity::Critical]
        .iter()
        .map(SqlField::to_sql)
        .collect()
}

fn texts<'a>(values: impl IntoIterator<Item = &'a String>) -> Vec<SqlValue> {
    values
        .into_iter()
        .map(|v| SqlValue::Text(v.clone()))
        .collect()
}

impl Jobs<'_> {
    fn captures(&self) -> StoreResult<&dyn ObjectStoreExt> {
        self.objects
            .get(ObjectKind::Capture)
            .ok_or_else(|| StoreError::invalid("no object store for captures"))
    }

    fn reader(&self) -> StoreResult<&dyn ManifestReader> {
        self.objects
            .manifests()
            .ok_or_else(|| StoreError::invalid("no reader for recording manifests"))
    }

    /// A walk over the recordings whose manifest is to be read.
    pub fn listing_walk(&self) -> ListingWalk {
        ListingWalk::default()
    }

    /// One step: first registers, a few at a time, what only the rows of protected sessions
    /// name; then reads the manifests of a page of recordings that are due. Deletes nothing.
    pub async fn list_recordings_step(&self, walk: &mut ListingWalk) -> StoreResult<()> {
        if !walk.registration.done {
            let since = recordings_since(self.state, self.actor).await?;
            self.register_sessions_step(&mut walk.registration, &walk.followed, since)
                .await?;
            return Ok(());
        }
        let now = self.state.now();
        let mut q = ListQuery::new(self.page(LISTINGS_PER_STEP));
        q.conditions = vec![
            Cond::In(
                "status".into(),
                vec![
                    RecordingStatus::Registered.to_sql(),
                    RecordingStatus::Unreadable.to_sql(),
                ],
            ),
            Cond::Le("next_try".into(), SqlValue::Timestamp(now)),
        ];
        q.after = walk.after;
        let page = self.state.list::<RecordingRow>(&q).await?;
        for row in page.items {
            walk.examined = walk.examined.saturating_add(1);
            walk.after = Some(row.record.id.uuid());
            match self.list_one(&row).await? {
                RecordingStatus::Listed => walk.listed += 1,
                RecordingStatus::Registered => walk.waiting += 1,
                RecordingStatus::Unreadable => walk.unreadable += 1,
            }
        }
        match page.next {
            Some(n) if walk.examined < MAX_RECORDS_PER_RUN => walk.after = Some(n),
            Some(_) => {
                walk.more = true;
                walk.done = true;
            }
            None => walk.done = true,
        }
        Ok(())
    }

    fn page(&self, most: u32) -> u32 {
        self.state.limits().max_list_rows.clamp(1, most)
    }

    /// Reads the manifest of `row` and writes what it names. The answer is where the row
    /// stands. An error is a store that cannot be asked, not a manifest that cannot be read.
    async fn list_one(&self, row: &Versioned<RecordingRow>) -> StoreResult<RecordingStatus> {
        let r = &row.record;
        if r.status == RecordingStatus::Listed {
            return Ok(RecordingStatus::Listed);
        }
        let now = self.state.now();
        match self.read_manifest(r).await? {
            Ok(objects) => {
                self.write_objects(r, &objects, true).await?;
                let mut listed = r.clone();
                listed.status = RecordingStatus::Listed;
                listed.next_try = now;
                self.put_recording(&listed, row.meta.revision).await?;
                Ok(RecordingStatus::Listed)
            }
            Err(Unread { why, may_name }) => {
                if !may_name.is_empty() {
                    self.write_objects(r, &may_name, false).await?;
                }
                let mut missed = r.clone();
                missed.tries = missed.tries.saturating_add(1);
                let age = now.duration_since(row.meta.created_at).unwrap_or_default();
                if age >= UNREADABLE_AFTER || missed.status == RecordingStatus::Unreadable {
                    missed.status = RecordingStatus::Unreadable;
                    missed.next_try = now.checked_add(KEPT_AGAIN).unwrap_or(now);
                } else {
                    let doubled = 1u64 << u32::try_from(missed.tries.clamp(0, 12)).unwrap_or(12);
                    let pause = Duration::from_secs(30 * doubled).min(LONGEST_PAUSE);
                    missed.next_try = now.checked_add(pause).unwrap_or(now);
                }
                tracing::debug!(session = %missed.session_id, why = %why, "manifest not read");
                let status = missed.status;
                self.put_recording(&missed, row.meta.revision).await?;
                Ok(status)
            }
        }
    }

    /// Stores a changed recording; a change made by someone else meanwhile wins.
    async fn put_recording(&self, row: &RecordingRow, revision: i64) -> StoreResult<()> {
        let cs = ChangeSet::new(self.actor).op(Op::Update {
            table: RecordingRow::TABLE,
            id: row.id.uuid(),
            expected_revision: revision,
            values: row.to_row(),
        });
        match self.state.apply(&cs).await {
            Ok(_) | Err(StoreError::Conflict { .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The objects the manifest of `r` names (`Ok`), or why it cannot be read (`Err` inside).
    async fn read_manifest(
        &self,
        r: &RecordingRow,
    ) -> StoreResult<Result<Vec<Sha256Digest>, Unread>> {
        let store = self.captures()?;
        let reader = self.reader()?;
        let Ok(digest) = Sha256Digest::parse(&r.manifest_sha256) else {
            return Ok(Err("the manifest digest is malformed".into()));
        };
        // A refusal that no retry changes is about this manifest, not about the store.
        let size = match store.head(&digest).await {
            Ok(None) => return Ok(Err("the manifest is not in the store".into())),
            Ok(Some(info)) => info.size,
            Err(e) if !e.is_retryable() => return Ok(Err(e.to_string().into())),
            Err(e) => return Err(e),
        };
        if size > MAX_MANIFEST_BYTES {
            return Ok(Err(format!("a manifest of {size} bytes").into()));
        }
        let mut stream = match store.get_stream(&digest).await {
            Ok(Some(stream)) => stream,
            Ok(None) => return Ok(Err("the manifest is not in the store".into())),
            Err(e) if !e.is_retryable() => return Ok(Err(e.to_string().into())),
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(c) => {
                    if u64::try_from(bytes.len().saturating_add(c.len())).unwrap_or(u64::MAX)
                        > MAX_MANIFEST_BYTES
                    {
                        return Ok(Err("a manifest larger than the limit".into()));
                    }
                    bytes.extend_from_slice(&c);
                }
                Err(StoreError::Integrity(e)) => return Ok(Err(e.into())),
                Err(e) if !e.is_retryable() => return Ok(Err(e.to_string().into())),
                Err(e) => return Err(e),
            }
        }
        if Sha256Digest::of(&bytes) != digest {
            return Ok(Err("the stored manifest does not have its digest".into()));
        }
        let why = match reader.read(&bytes) {
            Err(why) => why,
            Ok(m) if m.session_id != r.session_id => "the manifest is of another session".into(),
            Ok(m) if m.objects.len() > MAX_MANIFEST_OBJECTS => {
                format!("a manifest of {} objects", m.objects.len())
            }
            Ok(m) => return Ok(Ok(m.objects)),
        };
        Ok(Err(Unread {
            why,
            may_name: digest_shaped(&bytes),
        }))
    }

    /// Writes the object rows of `r`. When `exact` (the manifest was read), rows of names it
    /// does not have are removed: those of an earlier, unread look must not be deleted with it.
    async fn write_objects(
        &self,
        r: &RecordingRow,
        objects: &[Sha256Digest],
        exact: bool,
    ) -> StoreResult<()> {
        let recording = r.id.to_string();
        let have = self.objects_named(&recording).await?;
        let wanted: BTreeSet<String> = objects.iter().map(Sha256Digest::to_hex).collect();
        if exact {
            let stray: Vec<_> = have
                .iter()
                .filter(|v| !wanted.contains(&v.record.sha256))
                .cloned()
                .collect();
            self.purge_objects(&stray).await?;
        }
        let have: BTreeSet<String> = have.into_iter().map(|v| v.record.sha256).collect();
        let mut rows = Vec::new();
        for sha in wanted {
            if have.contains(&sha) {
                continue;
            }
            rows.push(RecordingObjectRow {
                id: derived_id(r.last_event, &format!("object:{recording}:{sha}"))?,
                sha256: sha,
                recording: recording.clone(),
                session_id: r.session_id.clone(),
            });
        }
        for chunk in rows.chunks(CHUNK.min(self.state.limits().max_ops.max(1))) {
            if !insert(self.state, self.actor, chunk).await? {
                return Err(StoreError::Constraint(
                    "the objects of a recording are being written elsewhere".into(),
                ));
            }
        }
        Ok(())
    }

    async fn objects_named(
        &self,
        recording: &str,
    ) -> StoreResult<Vec<Versioned<RecordingObjectRow>>> {
        self.state
            .list_all::<RecordingObjectRow>(
                vec![Cond::Eq(
                    "recording".into(),
                    SqlValue::Text(recording.to_owned()),
                )],
                MAX_MANIFEST_OBJECTS * 2,
            )
            .await
    }

    /// Recordings whose manifest has not been read and may name any object: older than
    /// [`LISTING_PATIENCE`], or built from a session's row, at any age.
    pub async fn recordings_blocking(&self) -> StoreResult<u64> {
        let old = before(self.state.now(), LISTING_PATIENCE);
        let registered = Cond::Eq("status".into(), RecordingStatus::Registered.to_sql());
        let late = [
            registered.clone(),
            Cond::Lt("created_at".into(), SqlValue::Timestamp(old)),
        ];
        let rebuilt = [
            registered,
            Cond::Ge("created_at".into(), SqlValue::Timestamp(old)),
            Cond::Eq("from_session".into(), SqlValue::Bool(true)),
        ];
        let late = self
            .state
            .count_rows(RecordingRow::TABLE, &late, false)
            .await?;
        let rebuilt = self
            .state
            .count_rows(RecordingRow::TABLE, &rebuilt, false)
            .await?;
        Ok(late.saturating_add(rebuilt))
    }

    /// Recordings of the last [`UPLOAD_GRACE`] registered by the last event of a farm node
    /// that marks nothing: bytes such a node offered again look untouched, so no object is
    /// deleted until none is left.
    pub async fn recordings_unmarked(&self) -> StoreResult<u64> {
        let recent = before(self.state.now(), UPLOAD_GRACE);
        let conditions = [
            Cond::Eq("marks_reoffers".into(), SqlValue::Bool(false)),
            Cond::Ge("last_event".into(), SqlValue::Timestamp(recent)),
            // A row built from a session's summary does not say either way.
            Cond::Eq("from_session".into(), SqlValue::Bool(false)),
        ];
        self.state
            .count_rows(RecordingRow::TABLE, &conditions, false)
            .await
    }

    /// How many recordings stand at `status`.
    pub async fn recordings_at(&self, status: RecordingStatus) -> StoreResult<u64> {
        self.state
            .count_rows(
                RecordingRow::TABLE,
                &[Cond::Eq("status".into(), status.to_sql())],
                false,
            )
            .await
    }

    /// A walk over the recordings older than `captures_days`, for
    /// [`Jobs::expire_recordings_step`].
    pub fn recording_walk(&self) -> RecordingWalk {
        RecordingWalk {
            report: RecordingExpiryReport {
                cutoff: Some(before(self.state.now(), days(self.policy.captures_days))),
                ..RecordingExpiryReport::default()
            },
            ..RecordingWalk::default()
        }
    }

    /// One step: a page of recordings past the captures period. Those a case refers to,
    /// `flagged` sessions, those with an alert above low severity and those whose objects may
    /// still be needed stay. Counts only when `count_only`, and writes nothing then. `gate` is
    /// asked before each delete of an object.
    pub async fn expire_recordings_step(
        &self,
        walk: &mut RecordingWalk,
        count_only: bool,
        flagged: &BTreeSet<String>,
        gate: Option<&dyn StepGate>,
    ) -> StoreResult<()> {
        if walk.done {
            return Ok(());
        }
        let now = self.state.now();
        let cutoff = walk.report.cutoff.unwrap_or_else(min_timestamp);
        if !walk.started {
            if count_only {
                walk.phase = Phase::Listed;
            } else {
                walk.since = Some(recordings_since(self.state, self.actor).await?);
            }
            walk.started = true;
        }
        // Nothing is deleted before every protected session has its row: an object it names
        // and no row says so would go with another recording.
        if walk.phase == Phase::Register {
            let since = walk.since.unwrap_or(now);
            let files = self
                .register_sessions_step(&mut walk.registration, flagged, since)
                .await?;
            walk.kept.extend(files);
            if walk.registration.done {
                walk.phase = Phase::Listed;
            }
            return Ok(());
        }
        walk.report.blocked_by = self.recordings_blocking().await?;
        walk.report.unmarked = self.recordings_unmarked().await?;
        if (walk.report.blocked_by > 0 || walk.report.unmarked > 0) && !count_only {
            walk.done = true;
            return Ok(());
        }
        let status = match walk.phase {
            Phase::Register | Phase::Listed => RecordingStatus::Listed,
            Phase::Unreadable => RecordingStatus::Unreadable,
        };
        let mut q = ListQuery::new(self.page(RECORDINGS_PER_STEP));
        q.conditions = vec![
            Cond::Eq("status".into(), status.to_sql()),
            Cond::Lt("last_event".into(), SqlValue::Timestamp(cutoff)),
        ];
        // Kept ones wait their turn; a count looks at every one.
        if walk.phase == Phase::Listed && !count_only {
            q.conditions
                .push(Cond::Le("next_try".into(), SqlValue::Timestamp(now)));
        }
        q.after = walk.after;
        let held = self.refs(Scope::Any, Sink::Rows).await?;
        let page = self.state.list::<RecordingRow>(&q).await?;
        let kept = self
            .kept_sessions(&page.items, flagged, &mut walk.alerts)
            .await?;
        let mut budget = OBJECTS_PER_STEP;
        for row in &page.items {
            let r = &row.record;
            let session = &r.session_id;
            let why = if held.references.sessions.contains(session) {
                Some(&mut walk.report.kept_case)
            } else if kept.flagged.contains(session) {
                Some(&mut walk.report.kept_flagged)
            } else if kept.severity.contains(session) {
                Some(&mut walk.report.kept_severity)
            } else if kept.unsure.contains(session) {
                Some(&mut walk.report.kept_unsure)
            } else {
                None
            };
            if let Some(counter) = why {
                walk.progress = Progress::default();
                *counter += 1;
                walk.report.examined += 1;
                if !count_only && walk.phase == Phase::Listed {
                    self.look_later(row, now).await?;
                }
            } else if count_only {
                walk.report.examined += 1;
                if walk.phase == Phase::Listed {
                    walk.report.deleted += 1;
                } else {
                    walk.report.unreadable_dropped += 1;
                }
            } else if walk.phase == Phase::Unreadable {
                walk.report.examined += 1;
                // Its names go with it; no object does.
                let names = self.objects_named(&r.id.to_string()).await?;
                let why = serde_json::json!({
                    "session": r.session_id, "manifest": r.manifest_sha256, "unreadable": true,
                });
                self.purge_recording(r, &names, REMOVED, why).await?;
                walk.report.unreadable_dropped += 1;
            } else {
                let removal = Removal {
                    held: &Names::Memory(&held.references),
                    kept: &walk.kept,
                    since: walk.since.unwrap_or(now),
                    age_grace: true,
                    purge: false,
                    action: REMOVED,
                };
                let mut counted = Counted::default();
                let end = self
                    .remove_recording(
                        r,
                        &removal,
                        gate,
                        &mut counted,
                        &mut budget,
                        &mut walk.progress,
                    )
                    .await;
                walk.report.objects_deleted += counted.objects;
                walk.report.bytes_deleted = walk.report.bytes_deleted.saturating_add(counted.bytes);
                walk.report.objects_shared += counted.shared;
                walk.report.objects_from_before += counted.from_before;
                if counted.unanswered {
                    walk.unanswered += 1;
                } else if counted.objects > 0 {
                    walk.unanswered = 0;
                }
                if let Some(why) = counted.failure {
                    walk.failed(&format!("recording of {}", r.session_id), &why);
                }
                match end? {
                    Removed::Yield => return Ok(()),
                    Removed::Later => {
                        walk.report.examined += 1;
                        walk.report.deferred += 1;
                        self.look_later(row, now).await?;
                    }
                    Removed::Done => {
                        walk.report.examined += 1;
                        walk.report.deleted += 1;
                    }
                }
                if walk.unanswered >= UNANSWERED_DELETES {
                    return Err(StoreError::Unavailable(
                        "the capture store does not answer deletes".into(),
                    ));
                }
            }
            walk.after = Some(r.id.uuid());
            walk.examined += 1;
        }
        match page.next {
            Some(n) if walk.examined < MAX_RECORDS_PER_RUN => walk.after = Some(n),
            Some(_) => {
                walk.report.more = true;
                walk.done = true;
            }
            None if walk.phase == Phase::Listed => {
                walk.phase = Phase::Unreadable;
                walk.after = None;
            }
            None => walk.done = true,
        }
        Ok(())
    }

    async fn look_later(&self, row: &Versioned<RecordingRow>, now: Timestamp) -> StoreResult<()> {
        let mut later = row.record.clone();
        later.next_try = now.checked_add(KEPT_AGAIN).unwrap_or(now);
        self.put_recording(&later, row.meta.revision).await
    }

    /// The audit record of a whole run over the recordings.
    pub async fn record_recording_expiry(&self, report: &RecordingExpiryReport) -> StoreResult<()> {
        self.audit("retention.recordings", "ObjectStore", "captures", report)
            .await
    }

    /// The sessions of a page of recordings that alerts above low severity or flags keep, as
    /// of now.
    async fn kept_sessions(
        &self,
        page: &[Versioned<RecordingRow>],
        flagged: &BTreeSet<String>,
        alerts_named: &mut AlertNames,
    ) -> StoreResult<Kept> {
        let mut kept = Kept::default();
        if page.is_empty() {
            return Ok(kept);
        }
        let sessions: BTreeSet<String> = page.iter().map(|r| r.record.session_id.clone()).collect();
        let text = texts(&sessions);
        let mut ids = Vec::new();
        for s in &sessions {
            match s.parse::<Id<Session>>() {
                Ok(id) => ids.push(id.to_sql()),
                // Nothing can be looked up about it.
                Err(_) => {
                    kept.unsure.insert(s.clone());
                }
            }
            if flagged.contains(s) {
                kept.flagged.insert(s.clone());
            }
        }
        if !ids.is_empty() {
            let rows = self
                .state
                .list_all::<SessionRow>(
                    vec![
                        Cond::In("id".into(), ids),
                        Cond::In("severity".into(), severities_above_low()),
                    ],
                    MAX_RECORDS_PER_RUN,
                )
                .await?;
            kept.severity
                .extend(rows.into_iter().map(|r| r.record.id.to_string()));
        }
        let alerts = self
            .state
            .list_all::<Alert>(
                vec![
                    Cond::In("session_id".into(), text.clone()),
                    Cond::In("severity".into(), severities_above_low()),
                ],
                MAX_RECORDS_PER_RUN,
            )
            .await?;
        kept.severity
            .extend(alerts.into_iter().filter_map(|a| a.record.session_id));
        for (column, value) in [("flagged", true), ("legal_hold", true)] {
            let records = self
                .state
                .list_all::<ObjectRecord>(
                    vec![
                        Cond::In("session_id".into(), text.clone()),
                        Cond::Eq(column.into(), SqlValue::Bool(value)),
                    ],
                    MAX_RECORDS_PER_RUN,
                )
                .await?;
            kept.flagged
                .extend(records.into_iter().filter_map(|r| r.record.session_id));
        }
        // Alerts name their sessions in a list.
        let Some(first) = page.iter().map(|r| r.record.last_event).min() else {
            return Ok(kept);
        };
        if self.read_alerts(alerts_named, first).await? {
            kept.severity.extend(
                sessions
                    .iter()
                    .filter(|s| alerts_named.named.contains(*s))
                    .cloned(),
            );
        } else {
            kept.unsure.extend(sessions);
        }
        Ok(kept)
    }

    /// Brings `names` up to date for sessions that ended from `first` on: every alert above
    /// low severity last seen since a week before it, then only those changed since the last
    /// look. `false`: more sessions are named than are held.
    async fn read_alerts(&self, names: &mut AlertNames, first: Timestamp) -> StoreResult<bool> {
        if names.overflow {
            return Ok(false);
        }
        let wanted = before(first, days(7));
        let now = self.state.now();
        let older = names.from.is_none_or(|from| wanted < from);
        let from = match names.from {
            Some(from) if !older => from,
            _ => wanted,
        };
        let mut conditions = vec![
            Cond::In("severity".into(), severities_above_low()),
            Cond::Ge("last_seen".into(), SqlValue::Timestamp(from)),
        ];
        if !older && let Some(at) = names.read_at {
            let changed = before(at, UPDATE_SLACK);
            conditions.push(Cond::Ge("updated_at".into(), SqlValue::Timestamp(changed)));
        }
        let mut after = None;
        loop {
            let mut q = ListQuery::new(self.state.limits().max_list_rows.clamp(1, 500));
            q.conditions.clone_from(&conditions);
            q.after = after;
            let page = self.state.list::<AlertDetails>(&q).await?;
            for alert in page.items {
                let d = alert.record;
                let cut = d
                    .sessions_cut
                    .unwrap_or(d.sessions.len() >= super::UNRECORDED_CUT);
                if cut {
                    names
                        .named
                        .extend(self.alert_sessions(d.id).await?.sessions);
                }
                names.named.extend(d.sessions);
                if names.named.len() > MAX_ALERT_NAMED {
                    names.overflow = true;
                    names.named.clear();
                    return Ok(false);
                }
            }
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        names.from = Some(from);
        names.read_at = Some(now);
        Ok(true)
    }

    /// Whether anything but the recording `id` names the object `sha`.
    async fn named_elsewhere(&self, sha: &str, id: &str, held: &Names<'_>) -> StoreResult<bool> {
        if held.has(RefKind::Sha256, sha).await? {
            return Ok(true);
        }
        let other = ListQuery::new(1)
            .when(Cond::Eq("sha256".into(), SqlValue::Text(sha.to_owned())))
            .when(Cond::Ne("recording".into(), SqlValue::Text(id.to_owned())));
        if !self
            .state
            .list::<RecordingObjectRow>(&other)
            .await?
            .items
            .is_empty()
        {
            return Ok(true);
        }
        let manifests = ListQuery::new(2).when(Cond::Eq(
            "manifest_sha256".into(),
            SqlValue::Text(sha.to_owned()),
        ));
        if self
            .state
            .list::<RecordingRow>(&manifests)
            .await?
            .items
            .iter()
            .any(|r| r.record.id.to_string() != id)
        {
            return Ok(true);
        }
        self.listed_file_needs(sha, held).await
    }

    /// Whether a stored-file record needs the recording's copy of `sha`. The pipeline writes
    /// one for every file of a session, and only the recording holds the bytes until the file
    /// is read (and so copied to the artifacts bucket).
    async fn listed_file_needs(&self, sha: &str, held: &Names<'_>) -> StoreResult<bool> {
        let mut query = ListQuery::new(ROWS_PER_DIGEST)
            .when(Cond::Eq("sha256".into(), SqlValue::Text(sha.to_owned())));
        query.include_deleted = true;
        let page = self.state.list::<ObjectRecord>(&query).await?;
        if page.next.is_some() {
            return Ok(true);
        }
        let sessions = page
            .items
            .iter()
            .filter_map(|r| r.record.session_id.clone());
        let sessions = held.among(RefKind::Session, sessions.collect()).await?;
        for row in page.items {
            let r = row.record;
            let matters = r.flagged
                || r.legal_hold
                || r.severity.is_some_and(|s| s > Severity::Low)
                || r.kind == ObjectKind::Capture
                || r.session_id.as_ref().is_some_and(|s| sessions.contains(s));
            if matters {
                return Ok(true);
            }
            let (Ok(digest), Some(files)) = (Sha256Digest::parse(sha), self.objects.get(r.kind))
            else {
                return Ok(true);
            };
            if files.head(&digest).await?.is_none() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// What is to happen to the object `sha` of the recording `id`.
    async fn verdict(&self, sha: &str, id: &str, removal: &Removal<'_>) -> StoreResult<Verdict> {
        let Ok(digest) = Sha256Digest::parse(sha) else {
            return Ok(Verdict::Absent);
        };
        if removal.kept.contains(sha) || self.named_elsewhere(sha, id, removal.held).await? {
            return Ok(Verdict::Shared);
        }
        let store = self.captures()?;
        let Some(info) = store.head(&digest).await? else {
            return Ok(Verdict::Absent);
        };
        let recent_from = before(self.state.now(), UPLOAD_GRACE);
        Ok(match info.last_modified {
            Some(at) if at >= removal.since => {
                let again = store.seen_again(&digest).await?;
                if again.is_some_and(|a| a > recent_from) || (removal.age_grace && at > recent_from)
                {
                    Verdict::Later
                } else {
                    Verdict::Delete(info.size)
                }
            }
            // Written before registration began: it may be anyone's.
            Some(_) => Verdict::FromBefore,
            None => Verdict::Later,
        })
    }

    /// [`Jobs::remove_objects`], and the audit record of what went when the recording is not
    /// removed by this call: after an error or a protection that waits, the walk may never
    /// come back, or may come back to keep the recording.
    async fn remove_recording(
        &self,
        r: &RecordingRow,
        removal: &Removal<'_>,
        gate: Option<&dyn StepGate>,
        counted: &mut Counted,
        budget: &mut usize,
        progress: &mut Progress,
    ) -> StoreResult<Removed> {
        let end = self
            .remove_objects(r, removal, gate, counted, budget, progress)
            .await;
        if matches!(end, Ok(Removed::Done)) {
            *progress = Progress::default();
            return end;
        }
        let audited = self.audit_objects(r, progress.objects).await;
        match &audited {
            Ok(()) => progress.objects = 0,
            Err(e) => tracing::warn!(
                session = %r.session_id, objects = progress.objects, error = %e,
                "objects removed and not audited"
            ),
        }
        // Only a yield goes on from where it stood.
        if !matches!(end, Ok(Removed::Yield)) {
            *progress = Progress::default();
        }
        let end = end?;
        audited.map(|()| end)
    }

    /// Deletes the objects of `r` that nothing else needs, then its rows. Every object is
    /// looked at first; when one has to stay for now, none is deleted. What may still be
    /// needed stays, and when that is for now only, the rows stay with it. The gate is asked
    /// for every object, and `budget` of them are dealt with: a later call goes on from
    /// `progress`.
    async fn remove_objects(
        &self,
        r: &RecordingRow,
        removal: &Removal<'_>,
        gate: Option<&dyn StepGate>,
        counted: &mut Counted,
        budget: &mut usize,
        progress: &mut Progress,
    ) -> StoreResult<Removed> {
        let store = self.captures()?;
        let id = r.id.to_string();
        if progress.recording != id {
            *progress = Progress {
                recording: id.clone(),
                ..Progress::default()
            };
        }
        let rows = self.objects_named(&id).await?;
        let mut names: BTreeSet<String> = rows.iter().map(|v| v.record.sha256.clone()).collect();
        names.insert(r.manifest_sha256.clone());
        loop {
            let after = progress.after.clone();
            for sha in names
                .iter()
                .filter(|s| after.as_ref().is_none_or(|a| *s > a))
            {
                if *budget == 0 {
                    return Ok(Removed::Yield);
                }
                if let Some(gate) = gate
                    && !gate.before_delete(DELETE_TIMEOUT).await?
                {
                    return Ok(Removed::Yield);
                }
                *budget -= 1;
                let verdict = self.verdict(sha, &id, removal).await?;
                if !progress.deleting {
                    if matches!(verdict, Verdict::Later) {
                        return Ok(Removed::Later);
                    }
                    progress.after = Some(sha.clone());
                    continue;
                }
                let size = match verdict {
                    Verdict::Delete(size) => size,
                    Verdict::Shared => {
                        counted.shared += 1;
                        progress.after = Some(sha.clone());
                        continue;
                    }
                    Verdict::FromBefore => {
                        counted.from_before += 1;
                        progress.after = Some(sha.clone());
                        continue;
                    }
                    Verdict::Absent => {
                        progress.after = Some(sha.clone());
                        continue;
                    }
                    Verdict::Later => {
                        progress.later = true;
                        progress.after = Some(sha.clone());
                        continue;
                    }
                };
                let Ok(digest) = Sha256Digest::parse(sha) else {
                    continue;
                };
                let recent_from = before(self.state.now(), UPLOAD_GRACE);
                let delete = async {
                    // Looked at once more, the gate may have waited: what is left unguarded
                    // is an offer between this look and the delete.
                    let again = store.seen_again(&digest).await?;
                    if again.is_some_and(|a| a > recent_from) {
                        return Ok::<_, StoreError>(None);
                    }
                    if removal.purge {
                        store.purge_versions(&digest).await.map(|n| Some(n > 0))
                    } else {
                        store.delete(&digest).await.map(Some)
                    }
                };
                let failure = match tokio::time::timeout(DELETE_TIMEOUT, delete).await {
                    Err(_) => {
                        counted.unanswered = true;
                        Some("the delete did not finish in time".to_owned())
                    }
                    Ok(Ok(None)) | Ok(Err(StoreError::Forbidden(_))) => {
                        progress.later = true;
                        None
                    }
                    Ok(Ok(Some(deleted))) => {
                        if deleted {
                            progress.objects += 1;
                            counted.objects += 1;
                            counted.bytes = counted.bytes.saturating_add(size);
                        }
                        None
                    }
                    Ok(Err(e)) => Some(e.to_string()),
                };
                if let Some(failure) = failure {
                    counted.failure = Some(failure);
                    return Ok(Removed::Later);
                }
                progress.after = Some(sha.clone());
            }
            if progress.deleting {
                break;
            }
            progress.deleting = true;
            progress.after = None;
        }
        if progress.later {
            return Ok(Removed::Later);
        }
        let why = serde_json::json!({
            "session": r.session_id, "manifest": r.manifest_sha256,
            "objects_deleted": progress.objects,
        });
        self.purge_recording(r, &rows, removal.action, why).await?;
        Ok(Removed::Done)
    }

    /// The audit record of objects removed from a recording whose rows stay.
    async fn audit_objects(&self, r: &RecordingRow, objects: u64) -> StoreResult<()> {
        if objects == 0 {
            return Ok(());
        }
        self.audit(
            "retention.recordings.objects_removed",
            "Recording",
            &r.id.to_string(),
            &serde_json::json!({ "session": r.session_id, "objects_deleted": objects }),
        )
        .await
    }

    async fn purge_objects(&self, objects: &[Versioned<RecordingObjectRow>]) -> StoreResult<()> {
        for chunk in objects.chunks(CHUNK.min(self.state.limits().max_ops.max(1))) {
            let mut cs = ChangeSet::new(self.actor);
            for o in chunk {
                cs = cs.op(Op::Purge {
                    table: RecordingObjectRow::TABLE,
                    id: o.record.id.uuid(),
                });
            }
            self.state.apply(&cs).await?;
        }
        Ok(())
    }

    /// Removes the rows of a recording, its object rows first; the recording's own goes in
    /// one change with the audit record that says so.
    async fn purge_recording(
        &self,
        r: &RecordingRow,
        objects: &[Versioned<RecordingObjectRow>],
        action: &str,
        why: serde_json::Value,
    ) -> StoreResult<()> {
        self.purge_objects(objects).await?;
        let cs = ChangeSet::new(self.actor)
            .op(Op::Purge {
                table: RecordingRow::TABLE,
                id: r.id.uuid(),
            })
            .audit(AuditInput::new(action, "Recording", r.id.to_string()).with_details(why));
        self.state.apply(&cs).await.map(drop)
    }

    /// The recordings of `sessions`.
    async fn recordings_of(
        &self,
        sessions: &BTreeSet<String>,
    ) -> StoreResult<Vec<Versioned<RecordingRow>>> {
        let mut out = Vec::new();
        let all: Vec<SqlValue> = texts(sessions);
        for chunk in all.chunks(CHUNK) {
            out.extend(
                self.state
                    .list_all::<RecordingRow>(
                        vec![Cond::In("session_id".into(), chunk.to_vec())],
                        MAX_RECORDS_PER_RUN,
                    )
                    .await?,
            );
        }
        Ok(out)
    }

    /// Registers what only the rows of the sessions of `case` name, so that no pass takes it
    /// before it is listed. Reads no manifest and deletes nothing.
    pub async fn register_case_recordings(
        &self,
        case: Id<rsh_core::ids::kind::Case>,
    ) -> StoreResult<()> {
        if self.objects.get(ObjectKind::Capture).is_none() || self.objects.manifests().is_none() {
            return Ok(());
        }
        let sessions = self
            .refs(Scope::One(case), Sink::Rows)
            .await?
            .references
            .sessions;
        let since = recordings_since(self.state, self.actor).await?;
        self.look_at_sessions(&sessions, since).await?;
        Ok(())
    }

    /// The hold of the objects of the recordings of `sessions`: set (`on`), or lifted where no
    /// case of `others` still needs them. A recording not registered or not listed yet is
    /// registered and listed first.
    pub(super) async fn mark_recordings(
        &self,
        sessions: &BTreeSet<String>,
        on: bool,
        others: &Held,
    ) -> StoreResult<RecordingHold> {
        let mut out = RecordingHold::default();
        // Without the captures store or a reader nothing is known of the recordings.
        if self.objects.get(ObjectKind::Capture).is_none() || self.objects.manifests().is_none() {
            return Ok(out);
        }
        let store = self.captures()?;
        let mut uncovered = BTreeSet::new();
        if on {
            let since = recordings_since(self.state, self.actor).await?;
            let looked = self.look_at_sessions(sessions, since).await?;
            out.unknown = u64::try_from(looked.unknown.len()).unwrap_or(u64::MAX);
            uncovered.extend(looked.unknown);
        }
        let mut seen = BTreeSet::new();
        // The bucket has no object lock: no object of it is asked about again.
        let mut unlockable = false;
        for row in self.recordings_of(sessions).await? {
            let session = &row.record.session_id;
            match self.list_one(&row).await? {
                RecordingStatus::Listed => {}
                RecordingStatus::Registered => {
                    out.unlisted += 1;
                    uncovered.insert(session.clone());
                }
                RecordingStatus::Unreadable => {
                    out.unreadable += 1;
                    uncovered.insert(session.clone());
                }
            }
            if unlockable {
                continue;
            }
            // The manifest is marked even when the rest is not known.
            let mut names: BTreeSet<String> = self
                .objects_named(&row.record.id.to_string())
                .await?
                .into_iter()
                .map(|v| v.record.sha256)
                .collect();
            names.insert(row.record.manifest_sha256.clone());
            for sha in names {
                if unlockable || !seen.insert(sha.clone()) {
                    continue;
                }
                let Ok(digest) = Sha256Digest::parse(&sha) else {
                    continue;
                };
                if !on && self.still_held(&sha, others).await? {
                    continue;
                }
                match store.set_legal_hold(&digest, on).await {
                    Ok(()) => out.applied += 1,
                    Err(StoreError::NotFound { .. }) => out.missing += 1,
                    Err(e) if !e.is_retryable() => {
                        unlockable = matches!(e, StoreError::Rejected(_));
                        if out.errors.len() < NAMED {
                            out.errors.push(e.to_string());
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        out.uncovered = uncovered.into_iter().take(NAMED).collect();
        Ok(out)
    }

    /// Whether another held case still needs the object `sha`. Looks for one row of the
    /// sessions of those cases: however many sessions name an object, few rows are read.
    async fn still_held(&self, sha: &str, others: &Held) -> StoreResult<bool> {
        if others.references.sha256.contains(sha) {
            return Ok(true);
        }
        let digest = SqlValue::Text(sha.to_owned());
        let sessions = texts(&others.references.sessions);
        for chunk in sessions.chunks(CHUNK) {
            let by_object = ListQuery::new(1)
                .when(Cond::Eq("sha256".into(), digest.clone()))
                .when(Cond::In("session_id".into(), chunk.to_vec()));
            if !self
                .state
                .list::<RecordingObjectRow>(&by_object)
                .await?
                .items
                .is_empty()
            {
                return Ok(true);
            }
            let by_manifest = ListQuery::new(1)
                .when(Cond::Eq("manifest_sha256".into(), digest.clone()))
                .when(Cond::In("session_id".into(), chunk.to_vec()));
            if !self
                .state
                .list::<RecordingRow>(&by_manifest)
                .await?
                .items
                .is_empty()
            {
                return Ok(true);
            }
        }
        let locked = [
            Cond::Eq("sha256".into(), digest),
            Cond::Eq("legal_hold".into(), SqlValue::Bool(true)),
        ];
        Ok(self
            .state
            .count_rows(ObjectRecord::TABLE, &locked, false)
            .await?
            > 0)
    }

    /// Removes the recordings of the network `subject`, apart from those of held cases. No age
    /// is needed; an object stays while anything else names it or may.
    pub(super) async fn erase_recordings(
        &self,
        subject: IpNet,
        held: &Names<'_>,
    ) -> StoreResult<RecordingErasure> {
        let mut out = RecordingErasure::default();
        let within = vec![Cond::Within("source_ip".into(), subject)];
        let rows = self
            .state
            .list_all::<RecordingRow>(within, MAX_RECORDS_PER_RUN)
            .await?;
        if rows.is_empty() {
            return Ok(out);
        }
        if self.objects.get(ObjectKind::Capture).is_none() || self.objects.manifests().is_none() {
            out.unlisted = u64::try_from(rows.len()).unwrap_or(u64::MAX);
            out.more = true;
            return Ok(out);
        }
        let since = recordings_since(self.state, self.actor).await?;
        // What any other recording names must be known before an object goes.
        let mut walk = self.listing_walk();
        while !walk.registration.done {
            self.list_recordings_step(&mut walk).await?;
        }
        // What a held session's row names and its recording does not say yet.
        let mut kept = BTreeSet::new();
        let mut past: Option<String> = None;
        loop {
            let page = held.page(RefKind::Session, past.as_deref(), CHUNK).await?;
            kept.extend(self.look_at_sessions(&page, since).await?.files);
            if page.len() < CHUNK {
                break;
            }
            past = page.last().cloned();
        }
        for _ in 0..MAX_ERASURE_LISTINGS {
            if walk.done() {
                break;
            }
            self.list_recordings_step(&mut walk).await?;
        }
        let mut listed = Vec::new();
        let sessions = rows.iter().map(|r| r.record.session_id.clone()).collect();
        let sessions = held.among(RefKind::Session, sessions).await?;
        for row in rows {
            if sessions.contains(&row.record.session_id) {
                out.held += 1;
                continue;
            }
            if self.list_one(&row).await? != RecordingStatus::Listed {
                out.unlisted += 1;
                out.more = true;
                continue;
            }
            listed.push(row.record);
        }
        // A recording not listed may name anything, and a farm node that marks nothing may
        // have offered any of these objects again.
        if self.recordings_blocking().await? > 0 || self.recordings_unmarked().await? > 0 {
            out.more |= !listed.is_empty();
            return Ok(out);
        }
        for r in listed {
            let removal = Removal {
                held,
                kept: &kept,
                since,
                age_grace: false,
                purge: true,
                action: "erasure.recording.removed",
            };
            let mut counted = Counted::default();
            let mut budget = usize::MAX;
            let mut progress = Progress::default();
            let end = self
                .remove_recording(&r, &removal, None, &mut counted, &mut budget, &mut progress)
                .await?;
            out.objects_deleted += counted.objects;
            out.objects_kept += counted.shared + counted.from_before;
            match end {
                Removed::Done => out.deleted += 1,
                Removed::Later | Removed::Yield => out.more = true,
            }
        }
        Ok(out)
    }

    /// Whether any row names the object `sha`. One row of each table is looked for: one body
    /// may be named by any number of sessions.
    async fn names_anything(&self, sha: &str) -> StoreResult<bool> {
        let one = |column: &str| {
            ListQuery::new(1).when(Cond::Eq(column.into(), SqlValue::Text(sha.to_owned())))
        };
        let by_object = self
            .state
            .list::<RecordingObjectRow>(&one("sha256"))
            .await?;
        if !by_object.items.is_empty() {
            return Ok(true);
        }
        let by_manifest = self
            .state
            .list::<RecordingRow>(&one("manifest_sha256"))
            .await?;
        if !by_manifest.items.is_empty() {
            return Ok(true);
        }
        let by_file = self.state.list::<ObjectRecord>(&one("sha256")).await?;
        Ok(!by_file.items.is_empty())
    }

    /// One step over the captures bucket: a page of objects, counting those older than
    /// [`UPLOAD_GRACE`] that nothing names (recordings from before registration, or whose
    /// event was lost). They are never deleted.
    pub async fn count_unnamed_step(&self, walk: &mut UnnamedWalk) -> StoreResult<()> {
        let store = self.captures()?;
        let after = walk.after.as_deref().map(Sha256Digest::parse).transpose();
        let after = after.map_err(|e| StoreError::invalid(format!("walk position: {e}")))?;
        let limit = usize::try_from(self.state.limits().max_list_rows.max(1))
            .unwrap_or(1)
            .min(1_000);
        let page = store.list(after, limit).await?;
        if page.is_empty() {
            walk.done = true;
            return Ok(());
        }
        walk.after = page.last().map(|o| o.sha256.to_hex());
        let old = before(self.state.now(), UPLOAD_GRACE);
        for object in page
            .iter()
            .filter(|o| o.last_modified.is_some_and(|at| at < old))
        {
            if !self.names_anything(&object.sha256.to_hex()).await? {
                walk.objects += 1;
                walk.bytes = walk.bytes.saturating_add(object.size);
            }
        }
        if page.len() < limit {
            walk.done = true;
        }
        Ok(())
    }
}
