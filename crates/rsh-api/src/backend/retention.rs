//! Retention on the stores (docs/06 §8): the settings of the console become ClickHouse TTL
//! clauses and S3 lifecycle rules, read back before they are called enforced, and the expiry
//! jobs of `rsh-store` run here for the rows and objects no rule deletes. The rule all of it
//! follows is written in `rsh_store::jobs`; this is the caller's part of it.
//!
//! * **Passes.** One process at a time (a [`Lease`]), every `interval`: put the rules back if
//!   the stores drifted, delete expired credential attempts and their rows, expired events and
//!   roll-ups, and expired captures. Each job writes its own audit record.
//! * **First pass.** It only counts and records what would be deleted; deletion starts one
//!   interval later. Until then no rule that deletes is on any store.
//! * **Case evidence.** While a case that is open, on legal hold or inside its legal period
//!   names events, the events table gets no delete rule (a TTL cannot spare a row); the jobs
//!   delete what is not evidence.
//! * **Protection before the answer.** A call that makes data evidence takes the rules lock,
//!   removes the delete rules, stores, and only then lets the passes look again
//!   ([`RetentionGuard::shield`]). The passes hold the same lock around each step that decides
//!   or deletes, so none works from what was stored before.
//! * **Always.** [`RetentionGuard`] works whether or not retention is applied; without
//!   `[retention] apply`, start-up takes every delete rule off and nothing is deleted.
//! * **What is not expired.** The session, visit, finding, source-link and alert rows of the
//!   state store: the policy names no period for them. The audit log is never deleted.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, Env};
use rsh_core::ids::Id;
use rsh_core::{CaseId, Timestamp};
use rsh_store::events::EventStore;
use rsh_store::jobs::{Buckets as JobBuckets, ExpiryPreview, Jobs};
use rsh_store::objects::{ObjectKind, ObjectStoreExt};
use rsh_store::retention::{RetentionPolicy, Transition};
use rsh_store::state::model::{Case as CaseRow, CaseItem as ItemRow, TokenTrip as TripRow, kind};
use rsh_store::state::{StateStore, StateStoreExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard};

use super::lease::{Lease, LeaseRecord};
use super::objects::Buckets;
use crate::app::AppState;
use crate::ids::TokenTripId;
use crate::modules::admin::settings::{
    CURRENT, ObjectTransition, RetentionApplier, RetentionCounts, RetentionGuard,
    RetentionPassView, RetentionRecord, RetentionSettings, Shield,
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
/// Name of the lease of the rules lock: who decides what a store may delete, one at a time.
const RULES_LEASE: &str = "retention_rules";
/// How long the rules lock outlives a process that died holding it.
const RULES_TTL: Duration = Duration::from_secs(600);
/// How long a call or a pass waits for the rules lock.
const RULES_WAIT: Duration = Duration::from_secs(60);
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
    passes: Arc<dyn Repository<PassRecord>>,
    cases: Arc<dyn Repository<Case>>,
    /// The rules lock: this process (the mutex) among all of them (the lease).
    one_at_a_time: Arc<Mutex<()>>,
    rules: Arc<Lease>,
    env: Arc<dyn Env>,
    every: Duration,
    rebuild_days: u32,
    wake: Notify,
}

/// The rules lock, held until dropped.
struct RulesLock {
    one: Option<OwnedMutexGuard<()>>,
    lease: Arc<Lease>,
}

impl Drop for RulesLock {
    fn drop(&mut self) {
        // The next holder of this process waits for the lease to be given up first. Without a
        // runtime the lease runs out by itself.
        if let Some(one) = self.one.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let lease = self.lease.clone();
            runtime.spawn(async move {
                lease.release().await;
                drop(one);
            });
        }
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
            passes,
            cases,
            one_at_a_time: Arc::new(Mutex::new(())),
            rules: Arc::new(Lease::new(leases, RULES_LEASE, env.as_ref())),
            env,
            every,
            rebuild_days,
            wake: Notify::new(),
        }
    }

    fn jobs<'a>(&'a self, policy: &'a RetentionPolicy) -> Jobs<'a> {
        let captures: &dyn ObjectStoreExt = self.buckets.captures.as_ref();
        Jobs {
            events: self.events.as_ref(),
            state: self.state.as_ref(),
            objects: JobBuckets::new().with(ObjectKind::Capture, captures),
            policy,
            actor: ACTOR,
        }
    }

    /// The jobs over every bucket: holds and tags reach samples and artifacts too.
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

    /// Takes the rules lock, waiting a bounded time for it.
    async fn lock(&self) -> Result<RulesLock, String> {
        let busy = || "retention is busy deleting; try again".to_owned();
        let deadline = tokio::time::Instant::now() + RULES_WAIT;
        let one = tokio::time::timeout_at(deadline, self.one_at_a_time.clone().lock_owned())
            .await
            .map_err(|_| busy())?;
        while !self
            .rules
            .hold(self.now(), RULES_TTL)
            .await
            .map_err(|e| e.to_string())?
        {
            if tokio::time::Instant::now() >= deadline {
                return Err(busy());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(RulesLock {
            one: Some(one),
            lease: self.rules.clone(),
        })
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

    /// Whether the first count has been done and deletion has started.
    async fn counted(&self) -> Result<bool, String> {
        Ok(self
            .previous()
            .await?
            .is_some_and(|p| p.counted_at.is_none()))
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

    /// Brings a starting server to the deletion rule: the stores' expiry works again, the
    /// evidence rows of attached token trips exist and, unless retention is `applied`, no rule
    /// of any store deletes anything, and the next deletion starts with a count.
    pub async fn prepare(&self, applied: bool) -> Result<(), String> {
        let text = |e: rsh_store::StoreError| e.to_string();
        let _lock = self.lock().await?;
        self.events.resume_expiry().await.map_err(text)?;
        self.token_trip_rows(None).await?;
        if applied {
            return Ok(());
        }
        self.events.remove_delete_rules(true).await.map_err(text)?;
        let policy = self.policy_in_force(None).await?;
        for (name, bucket) in self.named_buckets() {
            bucket
                .suspend_expiry(&policy)
                .await
                .map_err(|e| format!("{name} bucket: {e}"))?;
        }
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

    /// The stored settings as a store policy, else the deployment's.
    async fn policy_in_force(
        &self,
        settings: Option<&dyn Repository<RetentionRecord>>,
    ) -> Result<RetentionPolicy, String> {
        let stored = match settings {
            Some(repo) => repo.get(CURRENT).await.map_err(|e| e.to_string())?,
            None => None,
        };
        Ok(stored.map_or_else(|| self.baseline.clone(), |v| policy_of(&v.value.settings)))
    }

    /// Puts the rules of `policy` where the stores do not hold them; what still differs.
    async fn reconcile(&self, policy: &RetentionPolicy, held: bool) -> Vec<String> {
        let mut problems = self.reconcile_buckets(policy).await;
        problems.extend(self.reconcile_events(policy, held).await);
        problems
    }

    /// The events table. Rows still being brought to the rules (`RetentionDrift::pending`) are
    /// not a failure: `drift` reports them until they carry the periods.
    async fn reconcile_events(&self, policy: &RetentionPolicy, held: bool) -> Vec<String> {
        let delete_events = !held;
        let done = async {
            if self
                .events
                .retention_drift(policy, delete_events)
                .await?
                .is_empty()
            {
                return Ok(Vec::new());
            }
            self.events.apply_retention(policy, delete_events).await?;
            Ok(self
                .events
                .retention_drift(policy, delete_events)
                .await?
                .rules)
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

    /// The stored settings, else the deployment's. Read under the rules lock by whatever
    /// deletes: settings are stored under it too ([`RetentionApplier::apply`]).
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

    /// The policy in force, under the rules lock: what a step of a pass works with.
    async fn step(
        &self,
        settings: &dyn Repository<RetentionRecord>,
    ) -> Result<(RulesLock, RetentionPolicy), String> {
        let lock = self.lock().await?;
        let policy = policy_of(&self.settings_now(settings).await?);
        policy.validate()?;
        Ok((lock, policy))
    }

    /// One pass under the settings stored in `settings`, when `lease` can be held. `None` when
    /// another process holds it.
    pub async fn pass(
        &self,
        settings: &dyn Repository<RetentionRecord>,
        lease: &Lease,
    ) -> Result<Option<PassRecord>, String> {
        let hold = || async {
            lease
                .hold(self.now(), LEASE_TTL)
                .await
                .map_err(|e| e.to_string())
        };
        if !hold().await? {
            return Ok(None);
        }
        // Without the evidence rows nothing may be deleted.
        self.token_trip_rows(None).await?;
        let previous = self.previous().await?;
        // Set from the first count until deletion starts, one interval later.
        let counted_at = match &previous {
            None => Some(self.now()),
            Some(p) => p.counted_at,
        };
        let counting = counted_at.is_some_and(|at| {
            previous.is_none()
                || self
                    .now()
                    .duration_since(at)
                    .is_none_or(|age| age < self.every)
        });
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
        };
        let mut problems;
        {
            let lock = self.lock().await?;
            let current = self.settings_now(settings).await?;
            record.settings = digest(&current);
            let policy = policy_of(&current);
            policy.validate()?;
            let jobs = self.jobs(&policy);
            self.events
                .resume_expiry()
                .await
                .map_err(|e| e.to_string())?;
            record.held = jobs.holds_events().await.map_err(|e| e.to_string())?;
            problems = if counting {
                // Counting: no store may delete on its own.
                match self.events.remove_delete_rules(true).await {
                    Ok(()) => Vec::new(),
                    Err(e) => vec![format!("events store: {e}")],
                }
            } else {
                self.reconcile(&policy, record.held).await
            };
            if let Err(e) = jobs.keep_case_objects(None).await {
                problems.push(format!("files of cases keep their expiry tag: {e}"));
            }
            if counting {
                let preview = jobs.expiry_preview().await.map_err(|e| e.to_string())?;
                record.counted_at = counted_at;
                record.would_delete = Some(counts(preview));
            }
            drop(lock);
        }
        if !counting {
            // Each job in a step of its own: it reads the settings and what the cases refer
            // to, then deletes, and no change is stored meanwhile.
            if !hold().await? {
                return Ok(None);
            }
            let (lock, policy) = self.step(settings).await?;
            match self.jobs(&policy).expire_credentials().await {
                Ok(r) => {
                    record.events_deleted = record.events_deleted.saturating_add(r.events_deleted);
                    record.records_deleted = r.records_deleted;
                    record.more |= r.more;
                }
                Err(e) => problems.push(format!("expired credential attempts not deleted: {e}")),
            }
            drop(lock);
            if !hold().await? {
                return Ok(None);
            }
            let (lock, policy) = self.step(settings).await?;
            match self.jobs(&policy).downsample(self.rebuild_days).await {
                Ok(r) => {
                    record.events_deleted = record
                        .events_deleted
                        .saturating_add(r.events_expired)
                        .saturating_add(r.internal_events_expired);
                }
                Err(e) => problems.push(format!("expired events not deleted: {e}")),
            }
            drop(lock);
            if !hold().await? {
                return Ok(None);
            }
            let (lock, policy) = self.step(settings).await?;
            match self.jobs(&policy).expire_captures().await {
                Ok(r) => {
                    record.captures_deleted = r.deleted;
                    record.more |= r.more;
                }
                Err(e) => problems.push(format!("expired captures not deleted: {e}")),
            }
            drop(lock);
        }
        record.finished_at = self.now();
        record.problems = problems.into_iter().take(MAX_REASONS).map(reason).collect();
        self.remember(&record).await.map_err(|e| e.to_string())?;
        Ok(Some(record))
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
    /// resolves.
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
        let lease = Lease::new(leases, LEASE, self.env.as_ref());
        let work = async {
            if let Err(e) = self.prepare(true).await {
                // Each pass does it again before it deletes.
                tracing::warn!(error = %e, "retention could not prepare the stores");
            }
            loop {
                match self.pass(settings.as_ref(), &lease).await {
                    Ok(Some(r)) if r.would_delete.is_some() => {
                        let n = r.would_delete.unwrap_or_default();
                        tracing::warn!(
                            events = n.events,
                            rows = n.credential_records,
                            captures = n.captures,
                            problems = ?r.problems,
                            "retention counted and deleted nothing; deletion starts with the \
                             next pass"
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
                }
            }
        };
        tokio::select! {
            () = stop => {}
            () = work => {}
        }
        lease.release().await;
    }
}

impl RetentionApplier for StoreRetention {
    fn apply<'a>(&'a self, s: &'a RetentionSettings) -> BoxFuture<'a, Result<Shield, String>> {
        Box::pin(async move {
            let policy = policy_of(s);
            policy.validate()?;
            let lock = self.lock().await?;
            if !self.counted().await? {
                // Nothing that deletes reaches a store before the first count.
                self.events
                    .remove_delete_rules(true)
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(Shield::new(lock));
            }
            let held = self
                .jobs(&policy)
                .holds_events()
                .await
                .map_err(|e| e.to_string())?;
            // The events store deletes by itself once it has a rule: it is touched last, and only
            // when the buckets took theirs.
            let mut problems = self.reconcile_buckets(&policy).await;
            if problems.is_empty() {
                problems = self.reconcile_events(&policy, held).await;
            }
            if problems.is_empty() {
                Ok(Shield::new(lock))
            } else {
                Err(problems.join("; "))
            }
        })
    }

    fn drift<'a>(&'a self, s: &'a RetentionSettings) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            let text = |e: rsh_store::StoreError| e.to_string();
            let policy = policy_of(s);
            policy.validate()?;
            let held = self.jobs(&policy).holds_events().await.map_err(text)?;
            let mut out = self
                .events
                .retention_drift(&policy, !held)
                .await
                .map_err(text)?
                .into_all();
            for (_, bucket) in self.named_buckets() {
                out.extend(bucket.retention_drift(&policy).await.map_err(text)?);
            }
            let now = self.now();
            // Two intervals and an hour of work: beyond that the passes have stopped.
            let stale = self
                .every
                .saturating_mul(2)
                .saturating_add(Duration::from_secs(3600));
            match self.previous().await? {
                None => out.push("no expiry pass has run yet".to_owned()),
                Some(p) if p.counted_at.is_some() => out.push(
                    "the first pass only counted: deletion starts with the next one".to_owned(),
                ),
                Some(p) if p.settings != digest(s) => {
                    out.push("no expiry pass has run with these settings yet".to_owned());
                }
                Some(last) => {
                    if now
                        .duration_since(last.finished_at)
                        .is_some_and(|age| age > stale)
                    {
                        out.push(format!("the last expiry pass ran at {}", last.finished_at));
                    }
                    if last.more {
                        out.push("the last expiry pass left work for the next".to_owned());
                    }
                    out.extend(last.problems);
                }
            }
            out.truncate(MAX_REASONS);
            Ok(out.into_iter().map(reason).collect())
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
        Box::pin(async move {
            let lock = self.lock().await?;
            self.events
                .remove_delete_rules(false)
                .await
                .map_err(|e| e.to_string())?;
            Ok(Shield::new(lock))
        })
    }

    fn cover(&self, case: CaseId) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let text = |e: rsh_store::StoreError| e.to_string();
            self.token_trip_rows(Some(case)).await?;
            let jobs = self.jobs_for_objects(&self.baseline);
            let row = self.state.get::<CaseRow>(case).await.map_err(text)?;
            if row.is_some_and(|r| r.record.legal_hold) {
                let report = jobs.set_case_legal_hold(case, true).await.map_err(text)?;
                if !report.storage_errors.is_empty() {
                    // A bucket without object lock: the jobs still skip the objects.
                    tracing::warn!(
                        case = %report.case,
                        errors = report.storage_errors.len(),
                        first = %report.storage_errors.first().map_or("", String::as_str),
                        "stored objects carry no legal hold of their own"
                    );
                }
            }
            jobs.keep_case_objects(Some(case)).await.map_err(text)?;
            Ok(())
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
            self.jobs(&policy)
                .expiry_preview()
                .await
                .map(counts)
                .map_err(|e| e.to_string())
        })
    }

    fn last_pass(&self) -> BoxFuture<'_, Result<Option<RetentionPassView>, String>> {
        Box::pin(async move { Ok(self.previous().await?.map(|p| p.view())) })
    }
}
