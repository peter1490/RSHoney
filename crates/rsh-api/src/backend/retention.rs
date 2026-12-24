//! Retention on the stores (docs/06 §8): no store deletes by itself. The settings of the console
//! become tier moves and bucket rules for what has no exception, read back before they are
//! called enforced, and everything a period removes is deleted by one pass, in small steps. The
//! rule all of it follows is written in `rsh_store::jobs`; this is the caller's part of it.
//!
//! * **Passes.** One replica at a time (a [`Lease`]), every `interval` and after a change of the
//!   settings. Each delete is a step of its own under the rules lock: one class and one day of
//!   events, a batch of credential rows, a page of captures.
//! * **A step.** Reads the settings and the cases, sends one delete, waits until the events
//!   store says it is finished; after [`RetentionLimits::step`], or soon after a protection
//!   asks, stops it and confirms that it is gone. Only then the lock is given up.
//! * **Protection** ([`RetentionGuard::shield`]). Takes the rules lock, removes any rule that
//!   deletes by itself, finishes or stops every delete of events under way, whoever sent it, and
//!   only then lets the change be stored and covered. All of it within
//!   [`RetentionLimits::protect_within`], else 503 and nothing is stored.
//! * **The lock** is a lease of about a minute, renewed while it is held, so that a process that
//!   dies blocks nobody for long; a delete is sent only after a renewal. What stays: a process
//!   suspended for longer than the lease between that renewal and its send sends a delete under
//!   a lock it no longer holds. Its delete of events still spares what was protected since it
//!   read the cases, unless it runs more than a day later; only one that runs between another
//!   replica's look for deletes and the moment that replica's protection is recorded takes the
//!   rows of that change. What such a process deletes by key is not covered: one capture, or the
//!   credential step it had begun, up to
//!   [`CREDENTIAL_ROWS_PER_STEP`](rsh_store::jobs::CREDENTIAL_ROWS_PER_STEP) rows. Neither is a delete
//!   by key that a store applies after its client gave up.
//! * **Stopping.** Told that the server stops, a pass sends nothing more, stops its delete,
//!   records and audits what went, all within [`RetentionLimits::shutdown`]. Before each delete
//!   it writes where it is, so that the next pass can say that one died.
//! * **Counting.** The first pass, and every pass under a period shorter than the last one's,
//!   only counts and records what it would delete; deletion starts one interval later.
//! * **Always.** [`RetentionGuard`] works whether or not retention is applied; without
//!   `[retention] apply`, start-up takes every delete rule off and nothing is deleted.
//! * **What is not expired.** The session, visit, finding, source-link and alert rows of the
//!   state store: the policy names no period for them. The audit log is never deleted.

mod recordings;

pub use recordings::{RECORDINGS, RecordingSources, RecordingsRecord};

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::Mutex as SyncMutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::ids::Id;
use rsh_core::{AlertId, CaseId, Timestamp};
use rsh_store::events::EventStore;
use rsh_store::jobs::{
    Buckets as JobBuckets, CaptureWalk, CredentialExpiryReport, CredentialWalk, DownsampleReport,
    EventClass, ExpiryPreview, Jobs, RecordingExpiryReport, StepGate,
};
use rsh_store::objects::{ObjectKind, ObjectStoreExt};
use rsh_store::retention::{RetentionPolicy, Transition};
use rsh_store::state::model::{Case as CaseRow, CaseItem as ItemRow, TokenTrip as TripRow, kind};
use rsh_store::state::{AuditInput, StateStore, StateStoreExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::lease::{Lease, LeaseRecord};
use super::objects::Buckets;
use crate::app::AppState;
use crate::ids::TokenTripId;
use crate::modules::admin::settings::{
    AlertSessionCoverage, CURRENT, NotEnforced, NotEnforcedReason, ObjectTransition,
    RetentionApplier, RetentionCounts, RetentionGuard, RetentionPassView, RetentionRecord,
    RetentionSettings, Shield, Uncovered,
};
use crate::modules::cases::model::{Case, CaseItemKind};
use crate::store::{Repository, StoreError};

/// The collection of the last pass.
pub const PASSES: &str = "retention_pass";
const LAST: &str = "last";
/// Who the jobs write in the audit log.
const ACTOR: &str = "system:retention";
/// Name of the lease.
const LEASE: &str = "retention";
/// How long a pass holds its lease, renewed before each step.
const LEASE_TTL: Duration = Duration::from_secs(900);
/// Most cases read for the evidence rows (the capacity of their repository).
const MAX_CASES: usize = 100_000;
/// Name of the lease of the rules lock: who may delete or protect, one at a time.
const RULES_LEASE: &str = "retention_rules";
/// Name of the lease by which a protection that waits for the rules lock asks the step under
/// way to give way, whichever replica runs it.
const WANTED_LEASE: &str = "retention_wanted";
/// Key of what a pass writes before it sends a delete, and removes once its record is written:
/// found by a later pass, it is that of a process that died.
const UNDER_WAY: &str = "under_way";
/// How long such a request stands when nobody takes it back.
const WANTED_TTL: Duration = Duration::from_secs(30);

/// The times retention works with.
#[derive(Clone, Copy, Debug)]
pub struct RetentionLimits {
    /// How long a protection may take before it answers 503. Below the request limit.
    pub protect_within: Duration,
    /// How long a protection waits for the deletes it finds under way before stopping them.
    pub settle: Duration,
    /// How long a step waits for its delete before stopping it.
    pub step: Duration,
    /// How long a step lets its delete go on once a protection waits.
    pub yield_after: Duration,
    /// How long the rules lock outlives a process that died with it.
    pub lease: Duration,
    /// How long start-up waits for the merges of removed rules.
    pub prepare: Duration,
    /// How long a pass may take to stop its delete, record and audit once the server stops.
    /// Below the grace period of the deployment (compose 10 s, Kubernetes 30 s by default).
    pub shutdown: Duration,
}

impl Default for RetentionLimits {
    fn default() -> Self {
        Self {
            protect_within: Duration::from_secs(20),
            settle: Duration::from_secs(3),
            step: Duration::from_secs(600),
            yield_after: Duration::from_secs(2),
            lease: Duration::from_secs(60),
            prepare: Duration::from_secs(120),
            shutdown: Duration::from_secs(8),
        }
    }
}

/// Most reasons reported, and their longest length.
const MAX_REASONS: usize = 24;
const MAX_REASON: usize = 300;

/// What the last pass did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassRecord {
    /// SHA-256 of the settings it applied.
    pub settings: String,
    /// When it finished.
    pub finished_at: Timestamp,
    /// What it could not do.
    pub problems: Vec<String>,
    /// Events deleted (credential attempts and expired events).
    pub events_deleted: u64,
    /// Credential rows deleted from the state store.
    pub records_deleted: u64,
    /// Captures deleted.
    pub captures_deleted: u64,
    /// Whether events that cases refer to were spared.
    pub held: bool,
    /// A per-run limit left work for the next pass.
    pub more: bool,
    /// When the first pass counted, while deletion has not started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counted_at: Option<Timestamp>,
    /// What the pass would have deleted, when it only counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub would_delete: Option<RetentionCounts>,
    /// The periods it worked under: a shorter one in a later pass is counted first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub periods: Option<Periods>,
}

impl PassRecord {
    /// How many things it deleted.
    fn deleted(&self) -> u64 {
        self.events_deleted
            .saturating_add(self.records_deleted)
            .saturating_add(self.captures_deleted)
    }

    /// This record with what `other` deleted and could not do added to it.
    fn with(mut self, other: &Self) -> Self {
        self.events_deleted = self.events_deleted.saturating_add(other.events_deleted);
        self.records_deleted = self.records_deleted.saturating_add(other.records_deleted);
        self.captures_deleted = self.captures_deleted.saturating_add(other.captures_deleted);
        self.more = true;
        self.problems.extend(other.problems.iter().cloned());
        self.problems.truncate(MAX_REASONS);
        self
    }
}

/// The periods by which a pass deletes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Periods {
    /// Events.
    pub events_total_days: u32,
    /// Events of internal decoys (`None`: as every event).
    pub internal_events_days: Option<u32>,
    /// Credential attempts.
    pub credentials_days: u32,
    /// Aggregates (`None`: kept for good).
    pub aggregates_days: Option<u32>,
    /// Source roll-ups.
    pub source_rollup_days: u32,
    /// Captures.
    pub captures_days: u32,
    /// Closed cases.
    pub case_legal_days: u32,
}

impl Periods {
    /// The periods of `s`.
    pub fn of(s: &RetentionSettings) -> Self {
        Self {
            events_total_days: s.events_total_days,
            internal_events_days: s.internal_events_days,
            credentials_days: s.credentials_days,
            aggregates_days: s.aggregates_days,
            source_rollup_days: s.source_rollup_days,
            captures_days: s.captures_days,
            case_legal_days: s.case_legal_days,
        }
    }

    /// Whether any period is shorter than in `last`, a period that appears included.
    pub fn shorter_than(&self, last: &Self) -> bool {
        // Absent is the longest.
        let shorter = |now: Option<u32>, before: Option<u32>| {
            now.is_some_and(|now| before.is_none_or(|before| now < before))
        };
        self.events_total_days < last.events_total_days
            || shorter(self.internal_events_days, last.internal_events_days)
            || self.credentials_days < last.credentials_days
            || shorter(self.aggregates_days, last.aggregates_days)
            || self.source_rollup_days < last.source_rollup_days
            || self.captures_days < last.captures_days
            || self.case_legal_days < last.case_legal_days
    }
}

impl PassRecord {
    /// The record as served.
    fn view(&self) -> RetentionPassView {
        RetentionPassView {
            finished_at: self.finished_at,
            counted_only: self.would_delete.is_some(),
            counts: self.would_delete.unwrap_or(RetentionCounts {
                events: self.events_deleted,
                credential_records: self.records_deleted,
                captures: self.captures_deleted,
                more: self.more,
            }),
            held: self.held,
            problems: self.problems.clone(),
            recordings: None,
        }
    }
}

/// The settings of `p`.
pub fn settings_of(p: &RetentionPolicy) -> RetentionSettings {
    RetentionSettings {
        events_hot_days: p.events_hot_days,
        events_total_days: p.events_total_days,
        events_cold_volume: p.events_cold_volume.clone(),
        internal_events_days: p.internal_events_days,
        credentials_days: p.credentials_days,
        aggregates_days: p.aggregates_days,
        source_rollup_days: p.source_rollup_days,
        captures_days: p.captures_days,
        case_legal_days: p.case_legal_days,
        audit_min_days: p.audit_min_days,
        staging_days: p.staging_days,
        objects_transition: p.objects_transition.as_ref().map(|t| ObjectTransition {
            days: t.days,
            storage_class: t.storage_class.clone(),
        }),
        downsample_lag_hours: p.downsample_lag_hours,
    }
}

/// The store policy of `s`.
pub fn policy_of(s: &RetentionSettings) -> RetentionPolicy {
    RetentionPolicy {
        events_hot_days: s.events_hot_days,
        events_total_days: s.events_total_days,
        events_cold_volume: s.events_cold_volume.clone(),
        internal_events_days: s.internal_events_days,
        credentials_days: s.credentials_days,
        aggregates_days: s.aggregates_days,
        source_rollup_days: s.source_rollup_days,
        captures_days: s.captures_days,
        case_legal_days: s.case_legal_days,
        audit_min_days: s.audit_min_days,
        staging_days: s.staging_days,
        objects_transition: s.objects_transition.as_ref().map(|t| Transition {
            days: t.days,
            storage_class: t.storage_class.clone(),
        }),
        downsample_lag_hours: s.downsample_lag_hours,
    }
}

fn digest(s: &RetentionSettings) -> String {
    let json = serde_json::to_vec(s).unwrap_or_default();
    hex::encode(Sha256::digest(json))
}

fn reason(mut text: String) -> String {
    if text.len() > MAX_REASON {
        let mut end = MAX_REASON;
        while !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        text.truncate(end);
    }
    text
}

fn counts(p: ExpiryPreview) -> RetentionCounts {
    RetentionCounts {
        events: p.events,
        credential_records: p.credential_records,
        captures: p.captures,
        more: p.more,
    }
}

/// Retention on the stores of a [`StoreBackend`](super::StoreBackend).
pub struct StoreRetention {
    events: Arc<dyn EventStore>,
    state: Arc<dyn StateStore>,
    buckets: Buckets,
    baseline: RetentionPolicy,
    /// What the recordings part of a pass reads.
    recordings: Option<RecordingSources>,
    passes: Arc<dyn Repository<PassRecord>>,
    cases: Arc<dyn Repository<Case>>,
    /// The stored settings, once the server runs.
    settings: OnceLock<Arc<dyn Repository<RetentionRecord>>>,
    /// The rules lock: this process (the mutex) among all of them (the lease).
    one_at_a_time: Arc<Mutex<()>>,
    rules: Arc<Lease>,
    /// Protections of this process that wait for the lock, and what says so to other replicas.
    waiting: AtomicUsize,
    wanted: Arc<Lease>,
    /// Why retention has not started.
    blocked: SyncMutex<Option<String>>,
    limits: SyncMutex<RetentionLimits>,
    env: Arc<dyn Env>,
    every: Duration,
    rebuild_days: u32,
    wake: Notify,
    /// Set once the server stops, to the moment the pass has to be over.
    stopping: watch::Sender<Option<Instant>>,
    /// Whether the pass under way may have deleted: until then it can simply be dropped.
    deleting: AtomicBool,
    /// The revision of what this process wrote under [`UNDER_WAY`].
    marked: SyncMutex<Option<u64>>,
}

/// The rules lock, held until dropped and renewed while it is.
struct RulesLock {
    one: Option<OwnedMutexGuard<()>>,
    lease: Arc<Lease>,
    env: Arc<dyn Env>,
    ttl: Duration,
    stop: Option<oneshot::Sender<()>>,
    keeper: Option<JoinHandle<()>>,
}

impl RulesLock {
    /// Renews the lease, which is what a delete is sent under; an error when another process
    /// has it now.
    async fn renew(&self) -> Result<(), String> {
        let now = Timestamp::now(self.env.as_ref());
        match self.lease.hold(now, self.ttl).await {
            Ok(true) => Ok(()),
            Ok(false) => Err("the rules lock was lost to another process".to_owned()),
            Err(e) => Err(e.to_string()),
        }
    }
}

impl Drop for RulesLock {
    fn drop(&mut self) {
        // The next holder of this process waits for the lease to be given up first. Without a
        // runtime the lease runs out by itself.
        drop(self.stop.take());
        if let Some(one) = self.one.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let lease = self.lease.clone();
            let keeper = self.keeper.take();
            runtime.spawn(async move {
                if let Some(keeper) = keeper {
                    // Ended by the drop of `stop`: it is not renewing when the lease goes.
                    let _ = keeper.await;
                }
                lease.release().await;
                drop(one);
            });
        }
    }
}

/// A protection that waits for the rules lock, as long as this lives.
struct Waiting<'a>(&'a StoreRetention);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if self.0.waiting.fetch_sub(1, Ordering::SeqCst) == 1
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let wanted = self.0.wanted.clone();
            runtime.spawn(async move { wanted.release().await });
        }
    }
}

/// How the deleting part of a pass ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PassEnd {
    Done,
    /// The settings are not those the pass started with.
    Changed,
    /// The pass lease is gone.
    Lost,
    /// The server is stopping.
    Stopped,
    /// The send of a day got no answer: the class is left for the next pass.
    Unanswered,
}

/// How the delete of a step ended.
enum Waited {
    Done,
    /// Stopped at the step's time limit.
    TooLong,
    /// Stopped to let a protection through.
    GaveWay,
    /// Stopped because it would never run: the references it was sent with are not whole.
    Refused(String),
    /// Stopped because the server is stopping.
    Shutdown,
}

/// What a pass has deleted so far. It is kept apart from the steps, so that it is recorded and
/// audited however they end.
struct Tally {
    events: DownsampleReport,
    credentials: CredentialExpiryReport,
    rows: CredentialWalk,
    captures: CaptureWalk,
    recordings: RecordingExpiryReport,
}

/// Asked before each delete of a page of captures.
struct Gate<'a> {
    retention: &'a StoreRetention,
    lock: &'a RulesLock,
    since: Instant,
}

impl StepGate for Gate<'_> {
    fn before_delete(&self, _: Duration) -> BoxFuture<'_, Result<bool, rsh_store::StoreError>> {
        Box::pin(async move {
            let limits = self.retention.limits();
            if self.retention.halting() {
                return Ok(false);
            }
            if self.since.elapsed() >= limits.yield_after && self.retention.is_wanted().await {
                return Ok(false);
            }
            self.lock
                .renew()
                .await
                .map_err(rsh_store::StoreError::Unavailable)?;
            Ok(true)
        })
    }
}

/// Whether the store answered that it takes no such statement, so that none of it runs.
fn refused(e: &rsh_store::StoreError) -> bool {
    use rsh_store::StoreError as E;
    matches!(
        e,
        E::Rejected(_) | E::Invalid(_) | E::Schema(_) | E::Forbidden(_) | E::LimitExceeded { .. }
    )
}

/// `what` as the store answers it, within `deadline`.
async fn bounded<T>(
    deadline: Instant,
    what: &str,
    f: impl Future<Output = Result<T, rsh_store::StoreError>>,
) -> Result<T, String> {
    match tokio::time::timeout_at(deadline, f).await {
        Ok(r) => r.map_err(|e| format!("{what}: {e}")),
        Err(_) => Err(format!("{what}: no answer in time")),
    }
}

impl StoreRetention {
    /// Retention over these stores. `baseline` is the policy of the deployment's store
    /// configuration, in force until settings are stored; a pass runs every `every`, and
    /// rebuilds the roll-ups of the `rebuild_days` settled days first.
    #[expect(
        clippy::too_many_arguments,
        reason = "the parts of the backend it works on"
    )]
    pub(super) fn new(
        events: Arc<dyn EventStore>,
        state: Arc<dyn StateStore>,
        buckets: Buckets,
        baseline: RetentionPolicy,
        passes: Arc<dyn Repository<PassRecord>>,
        cases: Arc<dyn Repository<Case>>,
        leases: Arc<dyn Repository<LeaseRecord>>,
        env: Arc<dyn Env>,
        every: Duration,
        rebuild_days: u32,
    ) -> Self {
        Self {
            events,
            state,
            buckets,
            baseline,
            recordings: None,
            passes,
            cases,
            settings: OnceLock::new(),
            one_at_a_time: Arc::new(Mutex::new(())),
            rules: Arc::new(Lease::new(leases.clone(), RULES_LEASE, env.as_ref())),
            waiting: AtomicUsize::new(0),
            wanted: Arc::new(Lease::new(leases, WANTED_LEASE, env.as_ref())),
            blocked: SyncMutex::new(None),
            limits: SyncMutex::new(RetentionLimits::default()),
            env,
            every,
            rebuild_days,
            wake: Notify::new(),
            stopping: watch::Sender::new(None),
            deleting: AtomicBool::new(false),
            marked: SyncMutex::new(None),
        }
    }

    /// Changes the times retention works with (see [`RetentionLimits`]).
    pub fn set_limits(&self, limits: RetentionLimits) {
        *self.limits.lock() = limits;
    }

    fn limits(&self) -> RetentionLimits {
        *self.limits.lock()
    }

    /// The server is stopping: what deletes has [`RetentionLimits::shutdown`] from now to stop.
    fn halt(&self) {
        let deadline = Instant::now() + self.limits().shutdown;
        self.stopping.send_replace(Some(deadline));
    }

    fn halting(&self) -> bool {
        self.stopping.borrow().is_some()
    }

    /// Returns once the server is stopping.
    async fn halted(&self) {
        let mut told = self.stopping.subscribe();
        // The sender lives as long as `self`.
        let _ = told.wait_for(Option::is_some).await;
    }

    /// Returns once the server is stopping and only `quarters` of the time to stop are left.
    async fn overdue(&self, quarters: u32) {
        self.halted().await;
        let left = self.limits().shutdown / 4 * quarters;
        let deadline = *self.stopping.borrow();
        if let Some(deadline) = deadline {
            tokio::time::sleep_until(deadline.checked_sub(left).unwrap_or(deadline)).await;
        }
    }

    /// `step`, or `None` when the server stops first. Only for what may be left half done.
    async fn unless_halted<T>(&self, step: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            () = self.halted() => None,
            done = step => Some(done),
        }
    }

    /// Writes where the pass begun at `began` is, before it sends: a process that dies leaves
    /// this, and the next pass says so.
    async fn mark(&self, began: Timestamp, at: &str) -> Result<(), String> {
        let record = PassRecord {
            settings: String::new(),
            finished_at: began,
            problems: vec![reason(format!(
                "a pass begun at {began} was deleting {at} (sent at {}) and did not record its \
                 end: how much it deleted there is not known",
                self.now()
            ))],
            events_deleted: 0,
            records_deleted: 0,
            captures_deleted: 0,
            held: false,
            more: true,
            counted_at: None,
            would_delete: None,
            periods: None,
        };
        let written = async {
            match self.passes.get(UNDER_WAY).await? {
                None => self.passes.insert(UNDER_WAY, record).await,
                Some(v) => self.passes.update(UNDER_WAY, v.revision, record).await,
            }
        };
        let written = written
            .await
            .map_err(|e| format!("where the pass is could not be written: {e}"))?;
        *self.marked.lock() = Some(written.revision);
        Ok(())
    }

    /// Removes what this process wrote under [`UNDER_WAY`], unless another has written since.
    async fn unmark(&self) {
        let marked = self.marked.lock().take();
        if let Some(revision) = marked
            && let Err(e) = self.passes.delete(UNDER_WAY, revision).await
        {
            tracing::warn!(error = %e, "where the pass was is still written");
        }
    }

    /// What an earlier pass, which never recorded its end, left: said in the audit log, once.
    async fn unfinished(&self) -> Result<Option<String>, String> {
        let Some(left) = self
            .passes
            .get(UNDER_WAY)
            .await
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        let what = left.value.problems.first().cloned().unwrap_or_default();
        self.state
            .append_audit(
                ACTOR,
                AuditInput::new("retention.unfinished", "EventStore", "events")
                    .with_details(serde_json::json!({ "what": what })),
            )
            .await
            .map_err(|e| format!("not written to the audit log: {e}"))?;
        if let Err(e) = self.passes.delete(UNDER_WAY, left.revision).await {
            tracing::warn!(error = %e, "an unfinished pass will be reported again");
        }
        Ok(Some(what))
    }

    fn jobs<'a>(&'a self, policy: &'a RetentionPolicy) -> Jobs<'a> {
        let captures: &dyn ObjectStoreExt = self.buckets.captures.as_ref();
        Jobs {
            events: self.events.as_ref(),
            state: self.state.as_ref(),
            objects: JobBuckets::new()
                .with(ObjectKind::Capture, captures)
                .reading(&recordings::Manifests),
            policy,
            actor: ACTOR,
        }
    }

    /// The jobs over every bucket: holds reach samples and artifacts too.
    fn jobs_for_objects<'a>(&'a self, policy: &'a RetentionPolicy) -> Jobs<'a> {
        let mut jobs = self.jobs(policy);
        jobs.objects = jobs
            .objects
            .with(ObjectKind::Artifact, self.buckets.artifacts.as_ref())
            .with(ObjectKind::Sample, self.buckets.samples.as_ref())
            .with(ObjectKind::Profile, self.buckets.profiles.as_ref());
        jobs
    }

    fn named_buckets(&self) -> [(&'static str, &dyn ObjectStoreExt); 4] {
        [
            ("captures", self.buckets.captures.as_ref()),
            ("artifacts", self.buckets.artifacts.as_ref()),
            ("samples", self.buckets.samples.as_ref()),
            ("profiles", self.buckets.profiles.as_ref()),
        ]
    }

    fn now(&self) -> Timestamp {
        Timestamp::now(self.env.as_ref())
    }

    /// Says, until the result is dropped, that a protection waits for the rules lock.
    async fn ask(&self) -> Waiting<'_> {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let asked = Waiting(self);
        if let Err(e) = self.wanted.hold(self.now(), WANTED_TTL).await {
            tracing::warn!(error = %e, "other replicas cannot be asked to give way");
        }
        asked
    }

    /// Whether a protection waits, here or in another replica.
    async fn is_wanted(&self) -> bool {
        self.waiting.load(Ordering::SeqCst) > 0
            || self.wanted.held_by_other(self.now()).await.unwrap_or(false)
    }

    /// Takes the rules lock, waiting for it until `deadline`.
    async fn lock_until(&self, deadline: Instant) -> Result<RulesLock, String> {
        let busy = || "retention is busy deleting; try again".to_owned();
        let one = tokio::time::timeout_at(deadline, self.one_at_a_time.clone().lock_owned())
            .await
            .map_err(|_| busy())?;
        let ttl = self.limits().lease;
        while !self
            .rules
            .hold(self.now(), ttl)
            .await
            .map_err(|e| e.to_string())?
        {
            if Instant::now() >= deadline {
                return Err(busy());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let (stop, mut stopped) = oneshot::channel::<()>();
        let (lease, env) = (self.rules.clone(), self.env.clone());
        let keeper = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    () = tokio::time::sleep(ttl / 4) => {}
                }
                let held = lease.hold(Timestamp::now(env.as_ref()), ttl).await;
                if !matches!(held, Ok(true)) {
                    break;
                }
            }
        });
        Ok(RulesLock {
            one: Some(one),
            lease: self.rules.clone(),
            env: self.env.clone(),
            ttl,
            stop: Some(stop),
            keeper: Some(keeper),
        })
    }

    /// The rules lock for a step of a pass, after whoever protects.
    async fn lock_for_step(&self) -> Result<RulesLock, String> {
        let patience = Instant::now() + self.limits().protect_within;
        while self.is_wanted().await && Instant::now() < patience {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.lock_until(Instant::now() + self.limits().prepare)
            .await
    }

    /// The last pass.
    async fn previous(&self) -> Result<Option<PassRecord>, String> {
        Ok(self
            .passes
            .get(LAST)
            .await
            .map_err(|e| e.to_string())?
            .map(|v| v.value))
    }

    /// Writes the evidence rows of token trips attached before attaching one wrote a row: the
    /// expiry jobs read rows, not case documents. `only` one case, or every case.
    async fn token_trip_rows(&self, only: Option<CaseId>) -> Result<(), String> {
        let text = |e: StoreError| e.to_string();
        let cases = match only {
            Some(id) => {
                let key = id.to_string();
                let found = self.cases.get(&key).await.map_err(text)?;
                found.map(|v| (key, v)).into_iter().collect()
            }
            None => self.cases.scan(MAX_CASES).await.map_err(text)?,
        };
        for (key, case) in cases {
            let mut missing = false;
            for item in &case.value.items {
                if item.kind != CaseItemKind::TokenTrip {
                    continue;
                }
                let row = Id::<kind::CaseItem>::from_uuid(item.id.uuid());
                let Ok(row) = row else { continue };
                let stored = self.state.get::<ItemRow>(row).await;
                if stored.map_err(|e| e.to_string())?.is_none()
                    && self.names_evidence(item.ref_id.as_deref()).await?
                {
                    missing = true;
                }
            }
            if !missing {
                continue;
            }
            // Stored again as it is: its projection writes the rows.
            match self.cases.update(&key, case.revision, case.value).await {
                // Changed meanwhile: that change wrote them.
                Ok(_) | Err(StoreError::Conflict { .. }) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(())
    }

    /// Whether the token trip `id` names a session or an event.
    async fn names_evidence(&self, id: Option<&str>) -> Result<bool, String> {
        let Some(Ok(id)) = id.map(str::parse::<TokenTripId>) else {
            return Ok(false);
        };
        let Ok(id) = Id::<kind::TokenTrip>::from_uuid(id.uuid()) else {
            return Ok(false);
        };
        let row = self.state.get::<TripRow>(id).await;
        Ok(row.map_err(|e| e.to_string())?.is_some_and(|v| {
            v.record.event_key.is_some()
                || v.record
                    .detail
                    .pointer("/observed/session_id")
                    .is_some_and(serde_json::Value::is_string)
        }))
    }

    /// The stored settings as a store policy, else the deployment's.
    async fn policy_in_force(&self) -> Result<RetentionPolicy, String> {
        let stored = match self.settings.get() {
            Some(repo) => repo.get(CURRENT).await.map_err(|e| e.to_string())?,
            None => None,
        };
        Ok(stored.map_or_else(|| self.baseline.clone(), |v| policy_of(&v.value.settings)))
    }

    /// Removes every rule by which a store deletes by itself, and waits until no merge of the
    /// events store can still act on one.
    async fn remove_rules(
        &self,
        policy: &RetentionPolicy,
        deadline: Instant,
    ) -> Result<(), String> {
        // The store says its own reason a little before the deadline cuts it off.
        let left = deadline
            .saturating_duration_since(Instant::now())
            .mul_f32(0.9);
        bounded(
            deadline,
            "events store",
            self.events.remove_delete_rules(left),
        )
        .await?;
        bounded(
            deadline,
            "captures bucket",
            self.buckets.captures.remove_delete_rules(policy),
        )
        .await
    }

    /// Finishes or stops every delete of events under way, whoever sent it: a client that gave
    /// up, a process that died, another replica. Returns only when none can remove a row any
    /// more, the work a stopped one was doing included.
    async fn settle_deletes(&self, deadline: Instant) -> Result<(), String> {
        const WHAT: &str = "events store";
        let patience = deadline.min(Instant::now() + self.limits().settle);
        let mut pause = Duration::from_millis(10);
        loop {
            let left = bounded(deadline, WHAT, self.events.pending_deletes()).await?;
            if left == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!("{left} delete(s) of events are still under way"));
            }
            if Instant::now() >= patience {
                bounded(deadline, WHAT, self.events.cancel_deletes()).await?;
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_millis(200));
        }
    }

    /// The rules lock for a change that makes data evidence: once taken, no store deletes by
    /// itself and no delete of events is under way.
    async fn protect(&self) -> Result<RulesLock, String> {
        let deadline = Instant::now() + self.limits().protect_within;
        let lock = {
            let _waiting = self.ask().await;
            self.lock_until(deadline).await?
        };
        let policy = self.policy_in_force().await?;
        self.remove_rules(&policy, deadline).await?;
        self.settle_deletes(deadline).await?;
        Ok(lock)
    }

    /// Brings a starting server to the deletion rule, before a pass or anything else touches
    /// the merges: no rule of any store deletes, the evidence rows of attached token trips exist
    /// and, unless retention is `applied`, no delete is under way and the next one starts with a
    /// count. The reason of a failure is what `getRetention` reports until it succeeds.
    pub async fn prepare(&self, applied: bool) -> Result<(), String> {
        let done = self.prepare_stores(applied).await;
        *self.blocked.lock() = done.as_ref().err().cloned();
        done
    }

    async fn prepare_stores(&self, applied: bool) -> Result<(), String> {
        let deadline = Instant::now() + self.limits().prepare;
        let _lock = self.lock_until(deadline).await?;
        let policy = self.policy_in_force().await?;
        self.remove_rules(&policy, deadline).await?;
        self.token_trip_rows(None).await?;
        if applied {
            // On a server where nothing would tell when a delete is over, none is sent.
            return self
                .events
                .delete_preconditions()
                .await
                .map_err(|e| e.to_string());
        }
        self.settle_deletes(deadline).await?;
        match self.passes.get(LAST).await.map_err(|e| e.to_string())? {
            Some(v) => self
                .passes
                .delete(LAST, v.revision)
                .await
                .map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }

    /// [`Self::prepare`] for a server that applies no retention, again until it succeeds.
    pub async fn keep_everything(self: Arc<Self>) {
        while let Err(e) = self.prepare(false).await {
            tracing::error!(
                error = %e,
                "a store may still delete by a rule of its own; trying again in a minute"
            );
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        tracing::info!("no store deletes anything on its own");
    }

    /// Puts the bucket rules and tier moves of `policy` where they are not; what still differs.
    async fn reconcile(&self, policy: &RetentionPolicy) -> Vec<String> {
        let mut problems = self.reconcile_buckets(policy).await;
        problems.extend(self.reconcile_events(policy).await);
        problems
    }

    async fn reconcile_events(&self, policy: &RetentionPolicy) -> Vec<String> {
        let done = async {
            if self.events.retention_drift(policy).await?.is_empty() {
                return Ok(Vec::new());
            }
            self.events.apply_retention(policy).await?;
            self.events.retention_drift(policy).await
        };
        match done.await {
            Ok(drift) => drift,
            Err(e) => {
                let e: rsh_store::StoreError = e;
                vec![format!("events store: {e}")]
            }
        }
    }

    async fn reconcile_buckets(&self, policy: &RetentionPolicy) -> Vec<String> {
        let mut problems = Vec::new();
        for (name, bucket) in self.named_buckets() {
            let done = async {
                if bucket.retention_drift(policy).await?.is_empty() {
                    return Ok(Vec::new());
                }
                bucket.apply_retention(policy).await?;
                bucket.retention_drift(policy).await
            };
            match done.await {
                Ok(drift) => problems.extend(drift),
                Err(e) => {
                    let e: rsh_store::StoreError = e;
                    problems.push(format!("{name} bucket: {e}"));
                }
            }
        }
        problems
    }

    /// The stored settings, else the deployment's.
    async fn settings_now(
        &self,
        settings: &dyn Repository<RetentionRecord>,
    ) -> Result<RetentionSettings, String> {
        Ok(settings
            .get(CURRENT)
            .await
            .map_err(|e| e.to_string())?
            .map_or_else(|| settings_of(&self.baseline), |v| v.value.settings))
    }

    /// Renews the pass lease; `false` when another process has it.
    async fn keep(&self, lease: &Lease) -> Result<bool, String> {
        lease
            .hold(self.now(), LEASE_TTL)
            .await
            .map_err(|e| e.to_string())
    }

    /// The rules lock and the policy of one step; `None` when the settings are no longer those
    /// the pass started with (the next one counts what they shorten).
    async fn step(
        &self,
        settings: &dyn Repository<RetentionRecord>,
        started_with: &str,
    ) -> Result<Option<(RulesLock, RetentionPolicy)>, String> {
        let lock = self.lock_for_step().await?;
        let current = self.settings_now(settings).await?;
        if digest(&current) != started_with {
            return Ok(None);
        }
        Ok(Some((lock, policy_of(&current))))
    }

    /// One pass under the settings stored in `settings`, when `lease` can be held. `None` when
    /// another process holds it.
    pub async fn pass(
        &self,
        settings: &dyn Repository<RetentionRecord>,
        lease: &Lease,
    ) -> Result<Option<PassRecord>, String> {
        self.deleting.store(false, Ordering::SeqCst);
        if !self.keep(lease).await? {
            return Ok(None);
        }
        // Without the evidence rows nothing may be deleted.
        self.token_trip_rows(None).await?;
        let unfinished = self.unfinished().await?;
        let seen = self.passes.get(LAST).await.map_err(|e| e.to_string())?;
        let seen = seen.map(|v| v.revision);
        let previous = self.previous().await?;
        let (mut lost, mut failed) = (false, None);
        let mut record = PassRecord {
            settings: String::new(),
            finished_at: self.now(),
            problems: Vec::new(),
            events_deleted: 0,
            records_deleted: 0,
            captures_deleted: 0,
            held: false,
            more: false,
            counted_at: None,
            would_delete: None,
            periods: None,
        };
        let mut problems;
        let policy;
        {
            let _lock = self.lock_for_step().await?;
            let current = self.settings_now(settings).await?;
            record.settings = digest(&current);
            record.periods = Some(Periods::of(&current));
            policy = policy_of(&current);
            policy.validate()?;
            // A rule that deletes, set by hand or left over, goes before anything else.
            let deadline = Instant::now() + self.limits().prepare;
            problems = unfinished.into_iter().collect::<Vec<_>>();
            if let Err(e) = self.remove_rules(&policy, deadline).await {
                problems.push(e);
            }
            problems.extend(self.reconcile(&policy).await);
        }
        self.list_recordings(lease, &policy, &mut problems).await?;
        // Says when recordings were first looked at, whether this pass deletes or counts.
        if let Err(e) = self.recordings_counting().await {
            problems.push(format!("recordings not counted: {e}"));
        }
        let last = previous.as_ref().and_then(|p| p.periods);
        let shortened = record
            .periods
            .zip(last)
            .is_none_or(|(now, last)| now.shorter_than(&last));
        let counted_at = if shortened {
            Some(self.now())
        } else {
            previous.as_ref().and_then(|p| p.counted_at)
        };
        let counting = shortened
            || counted_at.is_some_and(|at| {
                self.now()
                    .duration_since(at)
                    .is_none_or(|age| age < self.every)
            });
        record.held = !self
            .jobs(&policy)
            .case_references()
            .await
            .map_err(|e| e.to_string())?
            .is_empty();
        if counting {
            // Deletes nothing, so it holds nobody up.
            let preview = self.recordings_preview(&policy).await?;
            self.recording_problems(&policy, &RecordingExpiryReport::default(), &mut problems)
                .await;
            record.counted_at = counted_at;
            record.would_delete = Some(counts(preview));
        } else if let Err(e) = self.events.delete_preconditions().await {
            record.more = true;
            problems.push(format!("nothing is deleted: {e}"));
        } else {
            self.deleting.store(true, Ordering::SeqCst);
            match self
                .delete(settings, lease, &policy, &mut record, &mut problems)
                .await
            {
                Ok(PassEnd::Done | PassEnd::Unanswered) => {}
                Ok(PassEnd::Changed) => {
                    record.more = true;
                    self.wake.notify_one();
                }
                Ok(PassEnd::Lost) => {
                    record.more = true;
                    lost = true;
                    problems.push("another process took the pass over".to_owned());
                }
                Ok(PassEnd::Stopped) => {
                    record.more = true;
                    problems.push("stopped: the server is shutting down".to_owned());
                }
                Err(e) => {
                    record.more = true;
                    problems.push(e.clone());
                    failed = Some(e);
                }
            }
        }
        if !lost && let Err(e) = self.count_unnamed(lease, &policy, &mut problems).await {
            problems.push(format!("stored objects not counted: {e}"));
        }
        record.finished_at = self.now();
        record.problems = problems.into_iter().take(MAX_REASONS).map(reason).collect();
        if lost {
            // The other process writes what it does; this one adds what it deleted itself.
            if record.deleted() > 0 {
                self.add_to_last(&record, seen)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            self.unmark().await;
            return Ok(None);
        }
        self.remember(&record).await.map_err(|e| e.to_string())?;
        self.unmark().await;
        match failed {
            Some(e) => Err(e),
            None => Ok(Some(record)),
        }
    }

    /// The deleting part of a pass. Whatever it deletes is counted in `record` and written to
    /// the audit log, however it ends.
    async fn delete(
        &self,
        settings: &dyn Repository<RetentionRecord>,
        lease: &Lease,
        policy: &RetentionPolicy,
        record: &mut PassRecord,
        problems: &mut Vec<String>,
    ) -> Result<PassEnd, String> {
        let jobs = self.jobs(policy);
        let cutoff = |days: u32| {
            self.now()
                .checked_sub(Duration::from_secs(u64::from(days) * 86_400))
                .unwrap_or(Timestamp::UNIX_EPOCH)
        };
        let mut tally = Tally {
            events: DownsampleReport {
                rebuilt: None,
                events_expired: 0,
                internal_events_expired: 0,
                rollups_pruned: Vec::new(),
            },
            credentials: CredentialExpiryReport {
                cutoff: cutoff(policy.credentials_days),
                events_deleted: 0,
                records_deleted: 0,
                more: false,
            },
            rows: CredentialWalk::default(),
            captures: jobs.capture_walk(),
            recordings: RecordingExpiryReport::default(),
        };
        let end = self
            .steps(settings, lease, &jobs, record, problems, &mut tally)
            .await;
        // The one way out of a pass that may have deleted.
        let Tally {
            events,
            mut credentials,
            rows,
            captures,
            recordings,
        } = tally;
        record.records_deleted = rows.deleted;
        record.captures_deleted = captures.report.deleted.saturating_add(recordings.deleted);
        record.more |= recordings.more;
        self.recording_problems(policy, &recordings, problems).await;
        record.more |= rows.more || captures.report.more;
        problems.extend(captures.report.failures.iter().cloned());
        if captures.report.failed > 0 {
            record.more = true;
            problems.push(format!(
                "{} captures could not be deleted",
                captures.report.failed
            ));
        }
        credentials.records_deleted = rows.deleted;
        credentials.more = rows.more;
        let written = [
            jobs.record_credential_expiry(&credentials).await,
            jobs.record_downsample(&events).await,
            jobs.record_capture_expiry(&captures.report).await,
            jobs.record_recording_expiry(&recordings).await,
        ];
        for e in written.into_iter().filter_map(Result::err) {
            problems.push(format!("not written to the audit log: {e}"));
        }
        // The entries above say what was deleted, not that the pass had more to do.
        let cut_short = match &end {
            Ok(PassEnd::Done | PassEnd::Unanswered) => None,
            Ok(PassEnd::Changed) => Some("the retention settings changed"),
            Ok(PassEnd::Lost) => Some("another process took the pass over"),
            Ok(PassEnd::Stopped) => Some("the server is shutting down"),
            Err(e) => Some(e.as_str()),
        };
        if let Some(why) = cut_short
            && record.deleted() > 0
            && let Err(e) = self
                .state
                .append_audit(
                    ACTOR,
                    AuditInput::new("retention.cut_short", "EventStore", "events")
                        .with_details(serde_json::json!({ "why": reason(why.to_owned()) })),
                )
                .await
        {
            problems.push(format!("not written to the audit log: {e}"));
        }
        end
    }

    /// The steps of a pass.
    async fn steps(
        &self,
        settings: &dyn Repository<RetentionRecord>,
        lease: &Lease,
        jobs: &Jobs<'_>,
        record: &mut PassRecord,
        problems: &mut Vec<String>,
        tally: &mut Tally,
    ) -> Result<PassEnd, String> {
        // Roll-ups hold aggregates: no case refers to a row of one, so no step is needed.
        match self
            .unless_halted(jobs.rebuild_settled_rollups(self.rebuild_days))
            .await
        {
            None => return Ok(PassEnd::Stopped),
            Some(Ok(range)) => tally.events.rebuilt = range,
            Some(Err(e)) => problems.push(format!("roll-ups not rebuilt: {e}")),
        }
        for class in EventClass::ALL {
            if !self.keep(lease).await? {
                return Ok(PassEnd::Lost);
            }
            if self.halting() {
                return Ok(PassEnd::Stopped);
            }
            let days = {
                let Some(step) = self
                    .unless_halted(self.step(settings, &record.settings))
                    .await
                else {
                    return Ok(PassEnd::Stopped);
                };
                let Some((_lock, policy)) = step? else {
                    return Ok(PassEnd::Changed);
                };
                match self.jobs(&policy).expired_days(class).await {
                    Ok(days) => days,
                    Err(e) => {
                        problems.push(format!("{} not deleted: {e}", class.name()));
                        continue;
                    }
                }
            };
            for day in days {
                let mut deleted = 0;
                let end = self
                    .delete_day(
                        settings,
                        lease,
                        (class, day),
                        record,
                        problems,
                        &mut deleted,
                    )
                    .await;
                let count = match class {
                    EventClass::Credentials => &mut tally.credentials.events_deleted,
                    EventClass::Everything => &mut tally.events.events_expired,
                    EventClass::Internal => &mut tally.events.internal_events_expired,
                };
                *count = count.saturating_add(deleted);
                record.events_deleted = record.events_deleted.saturating_add(deleted);
                match end {
                    Ok(PassEnd::Done) => {}
                    Ok(PassEnd::Unanswered) => break,
                    Ok(end) => return Ok(end),
                    // It would likely fail for the next day too.
                    Err(e) => {
                        problems.push(format!("{} not deleted: {e}", class.name()));
                        break;
                    }
                }
            }
        }
        if self.halting() {
            return Ok(PassEnd::Stopped);
        }
        if let Err(e) = jobs.prune_credential_rollup().await {
            problems.push(format!("credential roll-up not pruned: {e}"));
        }
        // Where the pass is, for a process that dies (`finished_at` is still its beginning).
        let began = record.finished_at;
        self.mark(began, "credential rows past their period")
            .await?;
        while !tally.rows.done() {
            if !self.keep(lease).await? {
                return Ok(PassEnd::Lost);
            }
            if self.halting() {
                return Ok(PassEnd::Stopped);
            }
            let Some(step) = self
                .unless_halted(self.step(settings, &record.settings))
                .await
            else {
                return Ok(PassEnd::Stopped);
            };
            let Some((lock, policy)) = step? else {
                return Ok(PassEnd::Changed);
            };
            lock.renew().await?;
            if let Err(e) = self
                .jobs(&policy)
                .expire_credential_rows(&mut tally.rows)
                .await
            {
                problems.push(format!("expired credential rows not deleted: {e}"));
                break;
            }
        }
        self.mark(began, "captures past their period").await?;
        while !tally.captures.done() {
            if !self.keep(lease).await? {
                return Ok(PassEnd::Lost);
            }
            if self.halting() {
                return Ok(PassEnd::Stopped);
            }
            let Some(step) = self
                .unless_halted(self.step(settings, &record.settings))
                .await
            else {
                return Ok(PassEnd::Stopped);
            };
            let Some((lock, policy)) = step? else {
                return Ok(PassEnd::Changed);
            };
            let gate = Gate {
                retention: self,
                lock: &lock,
                since: Instant::now(),
            };
            let done = self
                .jobs(&policy)
                .expire_captures_step(&mut tally.captures, false, Some(&gate))
                .await;
            if let Err(e) = done {
                problems.push(format!("expired captures not deleted: {e}"));
                break;
            }
        }
        self.mark(began, "session recordings past their period")
            .await?;
        match self
            .expire_recordings(
                settings,
                lease,
                &record.settings,
                problems,
                &mut tally.recordings,
            )
            .await?
        {
            PassEnd::Done => {}
            end => return Ok(end),
        }
        if self.halting() {
            return Ok(PassEnd::Stopped);
        }
        match jobs.prune_rollups().await {
            Ok(pruned) => tally.events.rollups_pruned = pruned,
            Err(e) => problems.push(format!("roll-ups not pruned: {e}")),
        }
        Ok(PassEnd::Done)
    }

    /// Deletes one class of events of one day, as many steps as protections make it take;
    /// `deleted` gets what went.
    async fn delete_day(
        &self,
        settings: &dyn Repository<RetentionRecord>,
        lease: &Lease,
        (class, day): (EventClass, Timestamp),
        record: &mut PassRecord,
        problems: &mut Vec<String>,
        deleted: &mut u64,
    ) -> Result<PassEnd, String> {
        loop {
            if !self.keep(lease).await? {
                return Ok(PassEnd::Lost);
            }
            if self.halting() {
                return Ok(PassEnd::Stopped);
            }
            let Some(step) = self
                .unless_halted(self.step(settings, &record.settings))
                .await
            else {
                return Ok(PassEnd::Stopped);
            };
            let Some((lock, policy)) = step? else {
                return Ok(PassEnd::Changed);
            };
            // What an earlier holder of the lock left under way.
            let settled =
                self.unless_halted(self.settle_deletes(Instant::now() + self.limits().step));
            let Some(settled) = settled.await else {
                return Ok(PassEnd::Stopped);
            };
            settled?;
            let jobs = self.jobs(&policy);
            let Some(planned) = self.unless_halted(jobs.plan_expired_day(class, day)).await else {
                return Ok(PassEnd::Stopped);
            };
            let Some(planned) = planned.map_err(|e| e.to_string())? else {
                return Ok(PassEnd::Done);
            };
            self.mark(record.finished_at, &format!("{}, day {day}", class.name()))
                .await?;
            // Sent only with more of the lease left than the client waits for the answer.
            lock.renew().await?;
            if self.halting() {
                return Ok(PassEnd::Stopped);
            }
            // A server that stops waits a quarter of its time for the answer, no longer.
            let sent = tokio::select! {
                sent = jobs.send_day_delete(&planned) => sent,
                () = self.overdue(3) => {
                    record.more = true;
                    problems.push(format!(
                        "a delete of {} got no answer before the server stopped: it may still run",
                        class.name()
                    ));
                    Ok(())
                }
            };
            // Whatever the client was told, the store may be deleting.
            let (waited, stopped) = self.wait_delete().await;
            if !stopped {
                record.more = true;
                problems.push(format!(
                    "a delete of {} could not be confirmed stopped: what it still deletes is \
                     not counted",
                    class.name()
                ));
            }
            // Without a count, what the delete was sent for is what may have gone.
            let counted = tokio::select! {
                counted = jobs.gone_of(&planned) => counted.map_err(|e| e.to_string()),
                () = self.overdue(1) => Err("no answer before the server stops".to_owned()),
            };
            let gone = counted.unwrap_or_else(|e| {
                problems.push(format!(
                    "up to {} of {} went and could not be counted: {e}",
                    planned.taken,
                    class.name()
                ));
                planned.taken
            });
            *deleted = deleted.saturating_add(gone);
            drop(lock);
            match waited {
                Waited::GaveWay => {}
                Waited::Shutdown => {
                    record.more = true;
                    return Ok(PassEnd::Stopped);
                }
                Waited::Refused(why) => {
                    record.more = true;
                    problems.push(format!(
                        "a delete of {} was refused and was stopped: {why}",
                        class.name()
                    ));
                    return Ok(PassEnd::Done);
                }
                Waited::TooLong => {
                    record.more = true;
                    problems.push(format!(
                        "a delete of {} did not finish within {:?} and was stopped",
                        class.name(),
                        self.limits().step
                    ));
                    return Ok(PassEnd::Done);
                }
                Waited::Done => {
                    return match sent {
                        // The server said no: nothing of it ran.
                        Err(e) if gone == 0 && refused(&e) => Err(e.to_string()),
                        // No answer: the server may have it, or get it yet.
                        Err(e) if gone == 0 => {
                            record.more = true;
                            problems.push(format!(
                                "a delete of {} got no answer and may still run: {e}",
                                class.name()
                            ));
                            Ok(PassEnd::Unanswered)
                        }
                        _ => Ok(PassEnd::Done),
                    };
                }
            }
        }
    }

    /// Waits for the delete a step sent. At the step's time limit, soon after a protection
    /// asks, or when the server stops, stops it. The second value is `false` when it could not
    /// be confirmed gone.
    async fn wait_delete(&self) -> (Waited, bool) {
        let why = self.unless_halted(self.watch_delete()).await;
        let why = why.unwrap_or(Waited::Shutdown);
        let gone = match why {
            Waited::Done => true,
            _ => self.stop_deletes().await,
        };
        (why, gone)
    }

    /// Returns when no delete is left, or says why the one under way is to be stopped.
    async fn watch_delete(&self) -> Waited {
        let limits = self.limits();
        let started = Instant::now();
        let mut asked: Option<Instant> = None;
        let mut pause = Duration::from_millis(10);
        loop {
            if matches!(self.events.pending_deletes().await, Ok(0)) {
                return Waited::Done;
            }
            if asked.is_none() && self.is_wanted().await {
                asked = Some(Instant::now());
            }
            if let Ok(Some(refused)) = self.events.delete_refusal().await {
                return Waited::Refused(refused);
            }
            if asked.is_some_and(|a| a.elapsed() >= limits.yield_after) {
                return Waited::GaveWay;
            }
            if started.elapsed() >= limits.step {
                return Waited::TooLong;
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_millis(500));
        }
    }

    /// Stops every delete of events and confirms that none is left. `false` when that cannot be
    /// confirmed: the store answers nothing for as long as the lease, or the server stops and
    /// half of its time to stop is over. Whatever protects looks for the delete itself.
    async fn stop_deletes(&self) -> bool {
        tokio::select! {
            gone = self.kill_deletes() => gone,
            () = self.overdue(2) => false,
        }
    }

    async fn kill_deletes(&self) -> bool {
        let give_up = self.limits().lease;
        let mut silent_since: Option<Instant> = None;
        let mut pause = Duration::from_millis(50);
        loop {
            if let Err(e) = self.events.cancel_deletes().await {
                tracing::warn!(error = %e, "a delete of events is not stopped yet");
            }
            match self.events.pending_deletes().await {
                Ok(0) => return true,
                Ok(_) => silent_since = None,
                Err(e) => {
                    if silent_since.get_or_insert_with(Instant::now).elapsed() >= give_up {
                        tracing::error!(error = %e, "a delete could not be confirmed gone");
                        return false;
                    }
                }
            }
            tokio::time::sleep(pause).await;
            let most = if self.halting() { 200 } else { 5_000 };
            pause = (pause * 2).min(Duration::from_millis(most));
        }
    }

    /// Records what a pass that was taken over had deleted: as the last pass, or added to the
    /// record another one wrote since this one began.
    async fn add_to_last(&self, ours: &PassRecord, seen: Option<u64>) -> Result<(), StoreError> {
        for _ in 0..3 {
            let done = match self.passes.get(LAST).await? {
                None => self.passes.insert(LAST, ours.clone()).await.map(drop),
                Some(v) => {
                    let record = if Some(v.revision) == seen {
                        ours.clone()
                    } else {
                        v.value.with(ours)
                    };
                    self.passes.update(LAST, v.revision, record).await.map(drop)
                }
            };
            match done {
                Err(StoreError::AlreadyExists | StoreError::Conflict { .. }) => {}
                other => return other,
            }
        }
        Err(StoreError::Unavailable(
            "what a pass deleted could not be recorded".into(),
        ))
    }

    async fn remember(&self, record: &PassRecord) -> Result<(), StoreError> {
        for _ in 0..2 {
            let done = match self.passes.get(LAST).await? {
                None => self.passes.insert(LAST, record.clone()).await.map(drop),
                Some(v) => self
                    .passes
                    .update(LAST, v.revision, record.clone())
                    .await
                    .map(drop),
            };
            match done {
                Err(StoreError::AlreadyExists | StoreError::Conflict { .. }) => {}
                other => return other,
            }
        }
        Ok(())
    }

    /// Runs passes every `interval`, and at once after settings are applied, until `stop`
    /// resolves. No pass runs before the stores hold no rule that deletes.
    ///
    /// A pass that may have deleted is not dropped then: it stops its delete, records and audits
    /// what went, and only then does this return, within [`RetentionLimits::shutdown`] or a
    /// little more. Give it the shutdown signal itself, and wait for it.
    pub async fn run(
        self: Arc<Self>,
        state: AppState,
        stop: impl std::future::Future<Output = ()> + Send,
    ) {
        let (Some(settings), Some(leases)) = (
            state.port::<dyn Repository<RetentionRecord>>(),
            state.port::<dyn Repository<LeaseRecord>>(),
        ) else {
            tracing::error!("retention is not run: the admin module is not registered");
            return;
        };
        drop(self.settings.set(settings.clone()));
        let lease = Lease::new(leases, LEASE, self.env.as_ref());
        self.stopping.send_replace(None);
        let work = async {
            loop {
                let Some(prepared) = self.unless_halted(self.prepare(true)).await else {
                    return;
                };
                let Err(e) = prepared else { break };
                tracing::error!(error = %e, "retention does not start");
                let again = tokio::time::sleep(self.every.min(Duration::from_secs(60)));
                if self.unless_halted(again).await.is_none() {
                    return;
                }
            }
            while !self.halting() {
                let pass = tokio::select! {
                    pass = self.pass(settings.as_ref(), &lease) => pass,
                    // Before it deletes anything, a pass is simply dropped.
                    () = async {
                        self.halted().await;
                        if self.deleting.load(Ordering::SeqCst) {
                            std::future::pending::<()>().await;
                        }
                    } => return,
                };
                match pass {
                    Ok(Some(r)) if r.would_delete.is_some() => {
                        let n = r.would_delete.unwrap_or_default();
                        tracing::warn!(
                            events = n.events,
                            rows = n.credential_records,
                            captures = n.captures,
                            problems = ?r.problems,
                            "retention counted and deleted nothing; deletion starts one \
                             interval later"
                        );
                    }
                    Ok(Some(r)) if r.problems.is_empty() => tracing::info!(
                        events = r.events_deleted,
                        rows = r.records_deleted,
                        captures = r.captures_deleted,
                        held = r.held,
                        more = r.more,
                        "retention pass"
                    ),
                    Ok(Some(r)) => {
                        tracing::warn!(problems = ?r.problems, "retention pass incomplete");
                    }
                    Ok(None) => tracing::debug!("another process runs retention"),
                    Err(e) => tracing::warn!(error = %e, "retention pass failed"),
                }
                tokio::select! {
                    () = tokio::time::sleep(self.every) => {}
                    () = self.wake.notified() => {}
                    () = self.halted() => {}
                }
            }
        };
        tokio::pin!(work);
        tokio::select! {
            () = &mut work => {}
            () = stop => {
                self.halt();
                work.await;
            }
        }
        // The rules lock is given up by a task of its own, which the process must not outrun.
        let left = async {
            drop(self.one_at_a_time.clone().lock_owned().await);
            lease.release().await;
        };
        let deadline = *self.stopping.borrow();
        match deadline {
            Some(deadline) => drop(tokio::time::timeout_at(deadline, left).await),
            None => left.await,
        }
    }
}

impl RetentionApplier for StoreRetention {
    fn apply<'a>(&'a self, s: &'a RetentionSettings) -> BoxFuture<'a, Result<Shield, String>> {
        Box::pin(async move {
            let policy = policy_of(s);
            policy.validate()?;
            // A longer period keeps more: no delete under a shorter one stays under way.
            let lock = self.protect().await?;
            let mut problems = self.reconcile_buckets(&policy).await;
            if problems.is_empty() {
                problems = self.reconcile_events(&policy).await;
            }
            if problems.is_empty() {
                Ok(Shield::new(lock))
            } else {
                Err(problems.join("; "))
            }
        })
    }

    fn drift<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> BoxFuture<'a, Result<Vec<NotEnforced>, String>> {
        use NotEnforcedReason as Why;
        Box::pin(async move {
            let text = |e: rsh_store::StoreError| e.to_string();
            let policy = policy_of(s);
            policy.validate()?;
            let mut out: Vec<NotEnforced> = self
                .blocked
                .lock()
                .as_ref()
                .map(|why| {
                    NotEnforced::new(Why::NotStarted, format!("retention has not started: {why}"))
                })
                .into_iter()
                .collect();
            let rules = |found: Vec<String>| {
                found
                    .into_iter()
                    .map(|detail| NotEnforced::new(Why::StoreRules, detail))
            };
            out.extend(rules(
                self.events.retention_drift(&policy).await.map_err(text)?,
            ));
            for (name, bucket) in self.named_buckets() {
                let found = bucket.retention_drift(&policy).await.map_err(text)?;
                out.extend(rules(
                    found
                        .into_iter()
                        .map(|d| format!("{name} bucket: {d}"))
                        .collect(),
                ));
            }
            let now = self.now();
            // Two intervals and an hour of work: beyond that the passes have stopped.
            let stale = self
                .every
                .saturating_mul(2)
                .saturating_add(Duration::from_secs(3600));
            match self.previous().await? {
                None => out.push(NotEnforced::new(Why::NoPass, "no expiry pass has run yet")),
                Some(p) if p.counted_at.is_some() => out.push(NotEnforced::new(
                    Why::CountedOnly,
                    "the last pass only counted: deletion starts one interval later",
                )),
                Some(p) if p.settings != digest(s) => out.push(NotEnforced::new(
                    Why::SettingsNotPassed,
                    "no expiry pass has run with these settings yet",
                )),
                Some(last) => {
                    if now
                        .duration_since(last.finished_at)
                        .is_some_and(|age| age > stale)
                    {
                        out.push(NotEnforced::new(
                            Why::PassOverdue,
                            format!("the last expiry pass ran at {}", last.finished_at),
                        ));
                    }
                    if last.more {
                        out.push(NotEnforced::new(
                            Why::WorkLeft,
                            "the last expiry pass left work for the next",
                        ));
                    }
                    out.extend(
                        last.problems
                            .into_iter()
                            .map(|detail| NotEnforced::new(Why::PassProblem, detail)),
                    );
                }
            }
            out.truncate(MAX_REASONS);
            Ok(out)
        })
    }

    fn baseline(&self) -> Option<RetentionSettings> {
        Some(settings_of(&self.baseline))
    }

    fn changed(&self) {
        // What the new settings shorten goes with the next pass, asked for now.
        self.wake.notify_one();
    }
}

impl RetentionGuard for StoreRetention {
    fn baseline(&self) -> RetentionSettings {
        settings_of(&self.baseline)
    }

    fn shield(&self) -> BoxFuture<'_, Result<Shield, String>> {
        Box::pin(async move { Ok(Shield::new(self.protect().await?)) })
    }

    fn cover(&self, case: CaseId) -> BoxFuture<'_, Result<(), Uncovered>> {
        Box::pin(async move {
            let of = |store: &'static str| {
                move |e: rsh_store::StoreError| Uncovered {
                    store,
                    error: e.to_string(),
                    detail: None,
                }
            };
            self.token_trip_rows(Some(case))
                .await
                .map_err(|error| Uncovered {
                    store: "state store",
                    error,
                    detail: None,
                })?;
            let jobs = self.jobs_for_objects(&self.baseline);
            // From here on every delete of events spares what the case refers to, one that was
            // sent and has not run included.
            let held = jobs
                .case_protection(case)
                .await
                .map_err(of("state or events store"))?;
            if !held.is_empty() {
                self.events
                    .add_protected(&held)
                    .await
                    .map_err(of("events store"))?;
            }
            // Held or not, the case's sessions have their recordings' rows from here on: no
            // pass takes what they name before it has read them.
            jobs.register_case_recordings(case)
                .await
                .map_err(of("state store or captures bucket"))?;
            let row = self
                .state
                .get::<CaseRow>(case)
                .await
                .map_err(of("state store"))?;
            if row.is_some_and(|r| r.record.legal_hold) {
                let report = jobs
                    .set_case_legal_hold(case, true)
                    .await
                    .map_err(of("store of stored files"))?;
                if !report.storage_errors.is_empty() {
                    // A bucket without object lock: the jobs still skip the objects.
                    tracing::warn!(
                        case = %report.case,
                        errors = report.storage_errors.len(),
                        first = %report.storage_errors.first().map_or("", String::as_str),
                        "stored objects carry no legal hold of their own"
                    );
                }
                recordings::covered(&report)?;
            }
            Ok(())
        })
    }

    fn alert_sessions(
        &self,
        alert: AlertId,
    ) -> BoxFuture<'_, Result<Option<AlertSessionCoverage>, String>> {
        Box::pin(async move {
            let id = Id::<rsh_core::ids::kind::Alert>::from_uuid(alert.uuid())
                .map_err(|e| e.to_string())?;
            let found = self
                .jobs(&self.baseline)
                .alert_sessions(id)
                .await
                .map_err(|e| e.to_string())?;
            Ok(Some(AlertSessionCoverage {
                sessions_total: found.total,
                sessions_kept: u64::try_from(found.sessions.len()).unwrap_or(u64::MAX),
                complete: found.complete,
            }))
        })
    }

    fn unmark(&self, case: CaseId) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.jobs_for_objects(&self.baseline)
                .mark_case_objects(case, false)
                .await
                .map(drop)
                .map_err(|e| e.to_string())
        })
    }

    fn preview<'a>(
        &'a self,
        s: &'a RetentionSettings,
    ) -> BoxFuture<'a, Result<RetentionCounts, String>> {
        Box::pin(async move {
            let policy = policy_of(s);
            policy.validate()?;
            self.recordings_preview(&policy).await.map(counts)
        })
    }

    fn last_pass(&self) -> BoxFuture<'_, Result<Option<RetentionPassView>, String>> {
        Box::pin(async move {
            let Some(pass) = self.previous().await? else {
                return Ok(None);
            };
            let mut view = pass.view();
            view.recordings = self.recordings_view().await?;
            Ok(Some(view))
        })
    }
}
