//! Retention on the stores (docs/06 §8): the settings of the console become ClickHouse TTL
//! clauses and S3 lifecycle rules, read back before they are called enforced, and the expiry
//! jobs of `rsh-store` run here for the rows and objects no rule deletes.
//!
//! * **Passes.** One process at a time (a [`Lease`]), every `interval`: put the rules back if
//!   the stores drifted, delete expired credential attempts and their rows, expired events and
//!   roll-ups, and expired captures. Each job writes its own audit record.
//! * **Case evidence.** While a case that is open or on legal hold names events, the events
//!   table gets no delete rule (a TTL cannot spare a row); the jobs delete what is not evidence.
//!   Captures linked to a case are kept by the job.
//! * **What is not expired.** The session, visit, finding, source-link and alert rows of the
//!   state store: the policy names no period for them. The audit log is never deleted.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_store::events::EventStore;
use rsh_store::jobs::{Buckets as JobBuckets, Jobs};
use rsh_store::objects::{ObjectKind, ObjectStoreExt};
use rsh_store::retention::{RetentionPolicy, Transition};
use rsh_store::state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use super::lease::{Lease, LeaseRecord};
use super::objects::Buckets;
use crate::app::AppState;
use crate::modules::admin::settings::{
    CURRENT, ObjectTransition, RetentionApplier, RetentionRecord, RetentionSettings,
};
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
    /// Whether events of cases on legal hold were spared.
    pub held: bool,
    /// A per-run limit left work for the next pass.
    pub more: bool,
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

/// Retention on the stores of a [`StoreBackend`](super::StoreBackend).
pub struct StoreRetention {
    events: Arc<dyn EventStore>,
    state: Arc<dyn StateStore>,
    buckets: Buckets,
    baseline: RetentionPolicy,
    passes: Arc<dyn Repository<PassRecord>>,
    env: Arc<dyn Env>,
    every: Duration,
    rebuild_days: u32,
    wake: Notify,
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

    fn named_buckets(&self) -> [(&'static str, &dyn ObjectStoreExt); 4] {
        [
            ("captures", self.buckets.captures.as_ref()),
            ("artifacts", self.buckets.artifacts.as_ref()),
            ("samples", self.buckets.samples.as_ref()),
            ("profiles", self.buckets.profiles.as_ref()),
        ]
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

    /// One pass under the settings stored in `settings`, when `lease` can be held. `None` when
    /// another process holds it.
    pub async fn pass(
        &self,
        settings: &dyn Repository<RetentionRecord>,
        lease: &Lease,
    ) -> Result<Option<PassRecord>, String> {
        let hold = || async {
            lease
                .hold(Timestamp::now(self.env.as_ref()), LEASE_TTL)
                .await
                .map_err(|e| e.to_string())
        };
        if !hold().await? {
            return Ok(None);
        }
        let current = settings
            .get(CURRENT)
            .await
            .map_err(|e| e.to_string())?
            .map_or_else(|| settings_of(&self.baseline), |v| v.value.settings);
        let policy = policy_of(&current);
        policy.validate()?;
        let held = self
            .jobs(&policy)
            .holds_events()
            .await
            .map_err(|e| e.to_string())?;
        let mut problems = self.reconcile(&policy, held).await;
        let mut record = PassRecord {
            settings: digest(&current),
            finished_at: Timestamp::now(self.env.as_ref()),
            problems: Vec::new(),
            events_deleted: 0,
            records_deleted: 0,
            captures_deleted: 0,
            held,
            more: false,
        };
        let jobs = self.jobs(&policy);
        if !hold().await? {
            return Ok(None);
        }
        match jobs.expire_credentials().await {
            Ok(r) => {
                record.events_deleted = record.events_deleted.saturating_add(r.events_deleted);
                record.records_deleted = r.records_deleted;
                record.more |= r.more;
            }
            Err(e) => problems.push(format!("expired credential attempts not deleted: {e}")),
        }
        if !hold().await? {
            return Ok(None);
        }
        match jobs.downsample(self.rebuild_days).await {
            Ok(r) => {
                record.events_deleted = record
                    .events_deleted
                    .saturating_add(r.events_expired)
                    .saturating_add(r.internal_events_expired);
            }
            Err(e) => problems.push(format!("expired events not deleted: {e}")),
        }
        if !hold().await? {
            return Ok(None);
        }
        match jobs.expire_captures().await {
            Ok(r) => {
                record.captures_deleted = r.deleted;
                record.more |= r.more;
            }
            Err(e) => problems.push(format!("expired captures not deleted: {e}")),
        }
        record.finished_at = Timestamp::now(self.env.as_ref());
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
            loop {
                match self.pass(settings.as_ref(), &lease).await {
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
    fn apply<'a>(&'a self, s: &'a RetentionSettings) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let policy = policy_of(s);
            policy.validate()?;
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
                Ok(())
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
            let now = Timestamp::now(self.env.as_ref());
            // Two intervals and an hour of work: beyond that the passes have stopped.
            let stale = self
                .every
                .saturating_mul(2)
                .saturating_add(Duration::from_secs(3600));
            match self.passes.get(LAST).await.map_err(|e| e.to_string())? {
                None => out.push("no expiry pass has run yet".to_owned()),
                Some(v) if v.value.settings != digest(s) => {
                    out.push("no expiry pass has run with these settings yet".to_owned());
                }
                Some(v) => {
                    let last = v.value;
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
        // The events rules, and the rows and objects no rule deletes, go with the next pass,
        // asked for now.
        self.wake.notify_one();
    }

    fn case_hold<'a>(
        &'a self,
        case: rsh_core::CaseId,
        held: bool,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let report = self
                .jobs(&self.baseline)
                .set_case_legal_hold(case, held)
                .await
                .map_err(|e| e.to_string())?;
            if !report.storage_errors.is_empty() {
                // A bucket without object lock: the jobs still skip the objects.
                tracing::warn!(
                    case = %report.case,
                    errors = report.storage_errors.len(),
                    first = %report.storage_errors.first().map_or("", String::as_str),
                    "stored objects carry no legal hold of their own"
                );
            }
            self.wake.notify_one();
            Ok(())
        })
    }
}
