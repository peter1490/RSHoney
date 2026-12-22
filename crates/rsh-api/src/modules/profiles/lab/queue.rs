//! The job queue: what is waiting, who holds it and until when. One worker holds at most one
//! job; a job that is not renewed goes back to the queue until it has been tried
//! [`MAX_ATTEMPTS`] times. A job that failed and may work later waits before it is offered
//! again, and one no worker finished in [`MAX_WAIT_SECONDS`] is given up.
//!
//! Open jobs are in one repository and finished ones in another, so that a poll reads only what
//! can still be done. Everything is changed by compare-and-swap, so that a restarted server or
//! a second instance sees the same queue.
//!
//! # The queue is the journal
//!
//! A job, the miss or session record it is about and the results are in different
//! repositories, and no write covers two of them. A request can be cut between two writes (the
//! request timeout, a server that stops, a store that fails). One rule keeps that repairable:
//! **a job is in the queue before any record names it, and stays among the open jobs until
//! every record its end changes is written.** The sweep finishes what a request left.
//!
//! - A cancel, a give-up at claim and a give-up by the sweep end the job, write the records,
//!   then [`LabQueue::settle`] it. A finished job still among the open ones is written again by
//!   the next sweep, and by a second cancel. Writing a record twice changes nothing.
//! - A miss replay is queued held back, so that no claim takes it, then written on its miss,
//!   then released. Once the request is over ([`REQUEST_GRACE_SECONDS`]) the sweep releases a
//!   job still held back whose miss lists it, and gives up one whose miss does not.
//! - A report is taken by [`LabQueue::reserve`], its records are written, then the job is
//!   ended. Cut in between, the job keeps its lease and the worker sends the report again. A
//!   cancel is refused from the reservation on: the report decides how the job ends, unless the
//!   lease lapses and the job is tried again.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_core::{Sha256Digest, Timestamp};
use serde::{Deserialize, Serialize};

use super::model::{
    CLAIM_SECONDS, ClaimedJob, DEFAULT_LEASE_SECONDS, LabJobKind, LabJobSpec, LabLease,
    LabQueueJob, LabQueueState, LabWorkerRef, MAX_ATTEMPTS, MAX_JOBS_KEPT, MAX_LEASE_SECONDS,
    MAX_PENDING_JOBS, MAX_RUN_SECONDS, MAX_WAIT_SECONDS, MIN_LEASE_SECONDS, REQUEST_GRACE_SECONDS,
    RETRY_WAIT_SECONDS,
};
use crate::auth::secret::{digest_eq, hash_secret, new_secret};
use crate::error::{ApiError, ErrorCode};
use crate::ids::{LabReplayId, LabWorkerId};
use crate::store::{Keyed, Repository, StoreError, Versioned};

/// How often a write that lost a race is tried again.
const RETRIES: usize = 8;
/// Most records read of the open jobs: what their repository holds.
const OPEN_SCAN: usize = 10_000;

/// A finished job. Its own record type, as the repositories are told apart by type.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LabDoneJob(pub LabQueueJob);

/// What a worker holds. A claim takes it first, by compare-and-swap, so that two claims made at
/// once by one worker cannot each get a job.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabSlot {
    /// The job the last claim handed out.
    pub job: Option<LabReplayId>,
    /// While a claim is being made: no other claim of this worker goes on before this time.
    pub claiming_until: Option<Timestamp>,
}

/// The queue over the repositories of jobs.
#[derive(Clone)]
pub struct LabQueue {
    jobs: Arc<dyn Repository<LabQueueJob>>,
    done: Arc<dyn Repository<LabDoneJob>>,
    slots: Arc<dyn Repository<LabSlot>>,
}

/// What a claim found: a job, and the jobs it gave up on while looking.
pub struct Claim {
    /// The job handed out, with its lease token.
    pub job: Option<ClaimedJob>,
    /// The record of the job handed out.
    pub record: Option<LabQueueJob>,
    /// Jobs whose lease lapsed after their last try: the caller records their failure.
    pub given_up: Vec<LabQueueJob>,
}

/// What a sweep found: the caller records it where the requesters look.
#[derive(Default)]
pub struct Swept {
    /// Given up: waited too long, or the lease lapsed on the last try. To be settled.
    pub failed: Vec<LabQueueJob>,
    /// Back in the queue: the lease lapsed.
    pub requeued: Vec<LabQueueJob>,
    /// Ended before this sweep and not settled: their records may be missing.
    pub unsettled: Vec<LabQueueJob>,
    /// Still held back by a request that is over: to be released or given up.
    pub held_back: Vec<LabQueueJob>,
}

fn add(t: Timestamp, seconds: u64) -> Result<Timestamp, ApiError> {
    t.checked_add(Duration::from_secs(seconds))
        .ok_or_else(ApiError::internal)
}

/// The refusal of a call that does not hold the job.
fn lost(detail: &'static str) -> ApiError {
    ApiError::new(ErrorCode::Conflict).detail(detail)
}

const HOLDS_ONE: &str = "this worker already holds a job: report it or let its lease lapse";
const CLAIMING: &str = "another claim of this worker is under way";
/// Why a cancellation is refused once the worker has reported.
pub const RECORDING: &str = "the lab's result is being recorded: the job ends with it";

/// Whether less than a request's life has passed since `t`.
fn recent(t: Timestamp, now: Timestamp) -> bool {
    now.duration_since(t)
        .is_none_or(|d| d < Duration::from_secs(REQUEST_GRACE_SECONDS))
}

/// A request may still be writing the report of this job.
fn writing(job: &LabQueueJob, now: Timestamp) -> bool {
    job.state == LabQueueState::Leased && job.reported_at.is_some_and(|t| recent(t, now))
}

/// The report decides how this job ends: it is being written, or its worker still holds the
/// job and sends it again.
pub fn reported(job: &LabQueueJob, now: Timestamp) -> bool {
    job.state == LabQueueState::Leased
        && job.reported_at.is_some()
        && (job.held(now) || writing(job, now))
}

fn holds(job: &LabQueueJob, worker: LabWorkerId) -> bool {
    job.lease.as_ref().is_some_and(|l| l.worker == worker)
}

/// Waiting for a worker: queued, or its lease lapsed.
fn free(job: &LabQueueJob, now: Timestamp) -> bool {
    job.state == LabQueueState::Queued || (job.state == LabQueueState::Leased && !job.held(now))
}

/// Asked for so long ago that nobody waits for it any more.
fn expired(job: &LabQueueJob, now: Timestamp) -> bool {
    now.duration_since(job.queued_at)
        .is_some_and(|d| d >= Duration::from_secs(MAX_WAIT_SECONDS))
}

/// Free, past its retry wait and not expired: a claim may take it.
fn ready(job: &LabQueueJob, now: Timestamp) -> bool {
    free(job, now)
        && !job.held_back
        && !writing(job, now)
        && job.not_before.is_none_or(|t| now >= t)
        && !expired(job, now)
}

/// Whether `worker` took the job and still has its lease, lapsed or not.
fn owned(job: &LabQueueJob, worker: LabWorkerId, token: &str) -> bool {
    let token: Sha256Digest = hash_secret(token);
    job.state == LabQueueState::Leased
        && job
            .lease
            .as_ref()
            .is_some_and(|l| l.worker == worker && digest_eq(&l.token_sha256, &token))
}

fn give_up_record(job: &LabQueueJob, reason: String, now: Timestamp) -> LabQueueJob {
    let mut next = job.clone();
    next.state = LabQueueState::Failed;
    next.lease = None;
    next.not_before = None;
    next.finished_at = Some(now);
    next.detail = Some(reason);
    next
}

/// Whether a job that failed goes back to the queue.
pub fn retries(job: &LabQueueJob, retryable: bool) -> bool {
    retryable && job.attempts < MAX_ATTEMPTS
}

fn lapsed_reason() -> String {
    format!("the lease lapsed on the last of {MAX_ATTEMPTS} tries")
}

impl LabQueue {
    /// Over `jobs` (open), `done` (finished) and `slots` (one per worker).
    pub fn new(
        jobs: Arc<dyn Repository<LabQueueJob>>,
        done: Arc<dyn Repository<LabDoneJob>>,
        slots: Arc<dyn Repository<LabSlot>>,
    ) -> Self {
        Self { jobs, done, slots }
    }

    /// The jobs still to be done.
    pub async fn open(&self) -> Result<Vec<Keyed<LabQueueJob>>, StoreError> {
        let mut jobs = self.jobs.scan(OPEN_SCAN).await?;
        jobs.retain(|(_, j)| j.value.pending());
        Ok(jobs)
    }

    /// Every job, open and finished, each once.
    pub async fn all(&self) -> Result<Vec<Keyed<LabQueueJob>>, StoreError> {
        let scan = MAX_JOBS_KEPT.saturating_mul(2);
        let mut all: BTreeMap<String, Versioned<LabQueueJob>> =
            self.jobs.scan(scan).await?.into_iter().collect();
        // A job found in both is finished: its open record is about to be removed.
        for (key, job) in self.done.scan(scan).await? {
            let job = Versioned {
                revision: job.revision,
                value: job.value.0,
            };
            all.insert(key, job);
        }
        Ok(all.into_iter().collect())
    }

    /// One job.
    pub async fn get(&self, id: LabReplayId) -> Result<Option<LabQueueJob>, StoreError> {
        let key = id.to_string();
        if let Some(job) = self.done.get(&key).await? {
            return Ok(Some(job.value.0));
        }
        Ok(self.jobs.get(&key).await?.map(|v| v.value))
    }

    /// Moves a finished job out of the open ones, without its request list: what the replay
    /// answered is in the session's evidence.
    async fn archive(&self, key: &str, job: Versioned<LabQueueJob>) -> Result<(), StoreError> {
        let mut kept = job.value;
        if let LabJobSpec::SessionReplay { requests, .. } = &mut kept.spec {
            requests.clear();
        }
        kept.artifacts.clear();
        match self.done.insert(key, LabDoneJob(kept)).await {
            Ok(_) | Err(StoreError::AlreadyExists) => {}
            Err(e) => return Err(e),
        }
        match self.jobs.delete(key, job.revision).await {
            Ok(()) | Err(StoreError::NotFound | StoreError::Conflict { .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Moves a finished job to the finished ones, once every record its end changes is
    /// written. Nothing to do for a job that is not finished, or already moved.
    pub async fn settle(&self, id: LabReplayId) -> Result<(), StoreError> {
        let key = id.to_string();
        match self.jobs.get(&key).await? {
            Some(job) if !job.value.pending() => self.archive(&key, job).await,
            _ => Ok(()),
        }
    }

    /// A finished job that is not settled.
    pub async fn unsettled(&self, id: LabReplayId) -> Result<Option<LabQueueJob>, StoreError> {
        let job = self.jobs.get(&id.to_string()).await?;
        Ok(job.map(|v| v.value).filter(|j| !j.pending()))
    }

    /// Queues `spec`. Refuses when too many jobs wait; drops the oldest finished ones when the
    /// queue's history is full.
    pub async fn enqueue(
        &self,
        id: LabReplayId,
        spec: LabJobSpec,
        requested_by: String,
        now: Timestamp,
    ) -> Result<LabQueueJob, ApiError> {
        self.add(id, spec, requested_by, now, false).await
    }

    /// [`Self::enqueue`], offered to no worker before [`Self::release`].
    pub async fn enqueue_held_back(
        &self,
        id: LabReplayId,
        spec: LabJobSpec,
        requested_by: String,
        now: Timestamp,
    ) -> Result<LabQueueJob, ApiError> {
        self.add(id, spec, requested_by, now, true).await
    }

    /// Offers a job that was held back to the workers.
    pub async fn release(&self, id: LabReplayId) -> Result<(), ApiError> {
        let key = id.to_string();
        for _ in 0..RETRIES {
            let job = self.jobs.get(&key).await?;
            let Some(job) = job.filter(|j| j.value.held_back && j.value.pending()) else {
                return Ok(());
            };
            let mut next = job.value;
            next.held_back = false;
            match self.jobs.update(&key, job.revision, next).await {
                Ok(_) => return Ok(()),
                Err(StoreError::Conflict { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(lost("the job kept changing; try again"))
    }

    async fn add(
        &self,
        id: LabReplayId,
        spec: LabJobSpec,
        requested_by: String,
        now: Timestamp,
        held_back: bool,
    ) -> Result<LabQueueJob, ApiError> {
        if self.open().await?.len() >= MAX_PENDING_JOBS {
            return Err(ApiError::unavailable().detail("the lab queue is full"));
        }
        let mut done = self.done.scan(MAX_JOBS_KEPT.saturating_mul(2)).await?;
        if done.len() >= MAX_JOBS_KEPT {
            done.sort_by_key(|(_, j)| j.value.0.finished_at.unwrap_or(j.value.0.queued_at));
            let excess = done.len().saturating_sub(MAX_JOBS_KEPT).saturating_add(1);
            for (key, job) in done.into_iter().take(excess) {
                match self.done.delete(&key, job.revision).await {
                    Ok(()) | Err(StoreError::Conflict { .. } | StoreError::NotFound) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let job = LabQueueJob {
            id,
            spec,
            state: LabQueueState::Queued,
            attempts: 0,
            queued_at: now,
            queued_by: requested_by,
            lease: None,
            worker: None,
            started_at: None,
            finished_at: None,
            detail: None,
            not_before: None,
            provenance: None,
            artifacts: Vec::new(),
            sets_not_stored: Vec::new(),
            held_back,
            reported_at: None,
        };
        Ok(self.jobs.insert(&id.to_string(), job).await?.value)
    }

    /// Hands the oldest job of a wanted kind to `worker`.
    pub async fn claim(
        &self,
        worker: LabWorkerId,
        name: &str,
        kinds: &[LabJobKind],
        lease_seconds: Option<u64>,
        now: Timestamp,
        env: &dyn Env,
    ) -> Result<Claim, ApiError> {
        let seconds = lease_seconds.unwrap_or(DEFAULT_LEASE_SECONDS);
        if !(MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&seconds) {
            return Err(ApiError::invalid_field(
                "lease_seconds",
                format!("{MIN_LEASE_SECONDS} to {MAX_LEASE_SECONDS}"),
            ));
        }
        // Take the worker's slot before looking: of two claims made at once, one gets it.
        let key = worker.to_string();
        let slot = self.slots.get(&key).await?;
        if let Some(s) = &slot {
            if s.value.claiming_until.is_some_and(|t| now < t) {
                return Err(lost(CLAIMING));
            }
            if let Some(id) = s.value.job
                && let Some(job) = self.jobs.get(&id.to_string()).await?
                && job.value.held(now)
                && holds(&job.value, worker)
            {
                return Err(lost(HOLDS_ONE));
            }
        }
        let reserved = LabSlot {
            job: None,
            claiming_until: Some(add(now, CLAIM_SECONDS)?),
        };
        let reserved = match slot {
            Some(s) => self.slots.update(&key, s.revision, reserved).await,
            None => self.slots.insert(&key, reserved).await,
        };
        let revision = match reserved {
            Ok(v) => v.revision,
            Err(StoreError::Conflict { .. } | StoreError::AlreadyExists) => {
                return Err(lost(CLAIMING));
            }
            Err(e) => return Err(e.into()),
        };
        let by = LabWorkerRef {
            id: worker,
            name: name.to_owned(),
        };
        let claim = self.take(&by, kinds, seconds, now, env).await;
        let taken = LabSlot {
            job: claim
                .as_ref()
                .ok()
                .and_then(|c| c.job.as_ref())
                .map(|j| j.id),
            claiming_until: None,
        };
        if let Err(e) = self.slots.update(&key, revision, taken).await {
            tracing::warn!(worker = key, error = %e, "lab worker slot not released");
        }
        claim
    }

    async fn take(
        &self,
        by: &LabWorkerRef,
        kinds: &[LabJobKind],
        seconds: u64,
        now: Timestamp,
        env: &dyn Env,
    ) -> Result<Claim, ApiError> {
        let worker = by.id;
        let all = self.open().await?;
        if all
            .iter()
            .any(|(_, j)| j.value.held(now) && holds(&j.value, worker))
        {
            return Err(lost(HOLDS_ONE));
        }
        let mut given_up = Vec::new();
        let mut open: Vec<Keyed<LabQueueJob>> = Vec::new();
        for (key, job) in all {
            let lapsed = job.value.state == LabQueueState::Leased
                && !job.value.held(now)
                && !writing(&job.value, now);
            if lapsed && job.value.attempts >= MAX_ATTEMPTS {
                let next = give_up_record(&job.value, lapsed_reason(), now);
                match self.jobs.update(&key, job.revision, next).await {
                    Ok(v) => given_up.push(v.value),
                    Err(StoreError::Conflict { .. } | StoreError::NotFound) => {}
                    Err(e) => return Err(e.into()),
                }
            } else if ready(&job.value, now)
                && (kinds.is_empty() || kinds.contains(&job.value.spec.kind()))
            {
                open.push((key, job));
            }
        }
        open.sort_by(|a, b| {
            a.1.value
                .queued_at
                .cmp(&b.1.value.queued_at)
                .then_with(|| a.0.cmp(&b.0))
        });
        for (key, job) in open {
            let token = new_secret(env);
            let mut next = job.value.clone();
            next.state = LabQueueState::Leased;
            next.attempts = next.attempts.saturating_add(1);
            next.started_at = next.started_at.or(Some(now));
            next.not_before = None;
            // The answers and the report of an earlier try are not this one's.
            next.artifacts.clear();
            next.reported_at = None;
            next.worker = Some(by.clone());
            next.lease = Some(LabLease {
                worker,
                token_sha256: hash_secret(&token),
                seconds,
                expires_at: add(now, seconds)?,
                deadline: add(now, MAX_RUN_SECONDS)?,
            });
            match self.jobs.update(&key, job.revision, next).await {
                Ok(v) => {
                    let lease_expires_at = v
                        .value
                        .lease
                        .as_ref()
                        .map(|l| l.expires_at)
                        .ok_or_else(ApiError::internal)?;
                    return Ok(Claim {
                        job: Some(ClaimedJob {
                            id: v.value.id,
                            spec: v.value.spec.clone(),
                            attempt: v.value.attempts,
                            lease: token,
                            lease_expires_at,
                        }),
                        record: Some(v.value),
                        given_up,
                    });
                }
                // Another claim took it first.
                Err(StoreError::Conflict { .. } | StoreError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Claim {
            job: None,
            record: None,
            given_up,
        })
    }

    /// The kinds a claim would find work for. Changes nothing.
    pub async fn waiting(&self, now: Timestamp) -> Result<Vec<LabJobKind>, StoreError> {
        let all = self.open().await?;
        Ok(LabJobKind::ALL
            .iter()
            .copied()
            .filter(|kind| {
                all.iter().any(|(_, j)| {
                    // One whose lease lapsed on its last try is given up by that claim.
                    ready(&j.value, now) && j.value.spec.kind() == *kind
                })
            })
            .collect())
    }

    /// The job, if `worker` holds it with `token` and the lease has not lapsed.
    pub async fn held(
        &self,
        id: LabReplayId,
        worker: LabWorkerId,
        token: &str,
        now: Timestamp,
    ) -> Result<Versioned<LabQueueJob>, ApiError> {
        let job = self.jobs.get(&id.to_string()).await?;
        let Some(job) = job.filter(|j| owned(&j.value, worker, token)) else {
            // A job that is gone from the open ones is finished, or never was.
            return Err(match self.get(id).await? {
                // Cancelled or given up: the worker is told which.
                Some(j) if j.state == LabQueueState::Failed => ApiError::new(ErrorCode::Conflict)
                    .detail(format!(
                        "this job has ended: {}",
                        j.detail.unwrap_or_else(|| "failed".to_owned())
                    )),
                Some(_) => lost("this worker does not hold this job"),
                None => ApiError::not_found("lab job"),
            });
        };
        if !job.value.held(now) {
            return Err(lost("the lease lapsed"));
        }
        Ok(job)
    }

    /// Takes `worker`'s report for writing: a cancellation is refused from here on (see
    /// [`reported`]).
    pub async fn reserve(
        &self,
        id: LabReplayId,
        worker: LabWorkerId,
        token: &str,
        now: Timestamp,
    ) -> Result<(), ApiError> {
        for _ in 0..RETRIES {
            let job = self.held(id, worker, token, now).await?;
            let mut next = job.value;
            next.reported_at = Some(now);
            match self.jobs.update(&id.to_string(), job.revision, next).await {
                Ok(_) => return Ok(()),
                Err(StoreError::Conflict { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(lost("the job kept changing; report again"))
    }

    /// Records on the job `worker` holds which of the probe sets it just published were not
    /// stored.
    pub async fn note_sets(
        &self,
        id: LabReplayId,
        worker: LabWorkerId,
        token: &str,
        not_stored: &[String],
        now: Timestamp,
    ) -> Result<(), ApiError> {
        for _ in 0..RETRIES {
            let job = self.held(id, worker, token, now).await?;
            if job.value.sets_not_stored == not_stored {
                return Ok(());
            }
            let mut next = job.value;
            next.sets_not_stored = not_stored.to_vec();
            match self.jobs.update(&id.to_string(), job.revision, next).await {
                Ok(_) => return Ok(()),
                Err(StoreError::Conflict { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(lost("the job kept changing; publish again"))
    }

    /// Renews a lease, not past its deadline.
    pub async fn renew(
        &self,
        id: LabReplayId,
        worker: LabWorkerId,
        token: &str,
        now: Timestamp,
    ) -> Result<Timestamp, ApiError> {
        let job = self.held(id, worker, token, now).await?;
        let mut next = job.value;
        let lease = next.lease.as_mut().ok_or_else(ApiError::internal)?;
        if now >= lease.deadline {
            return Err(lost("the job ran past its longest time"));
        }
        lease.expires_at = add(now, lease.seconds)?.min(lease.deadline);
        let until = lease.expires_at;
        self.jobs
            .update(&id.to_string(), job.revision, next)
            .await
            .map_err(|e| match e {
                StoreError::Conflict { .. } => lost("the job changed; retry"),
                e => e.into(),
            })?;
        Ok(until)
    }

    /// Ends the job `worker` reported: `Ok(detail)` when it is done, `Err(retryable, reason)`
    /// when it could not be done. A retryable failure goes back to the queue while tries remain,
    /// after a wait (see [`retries`]).
    ///
    /// The caller has written the result first. The lease may have lapsed while it did so; a job
    /// another claim took since is left to that claim.
    pub async fn finish(
        &self,
        id: LabReplayId,
        worker: LabWorkerId,
        token: &str,
        outcome: Result<Option<String>, (bool, String)>,
        provenance: Option<super::model::LabProvenance>,
        now: Timestamp,
    ) -> Result<LabQueueJob, ApiError> {
        for _ in 0..RETRIES {
            let Some(job) = self
                .jobs
                .get(&id.to_string())
                .await?
                .filter(|j| owned(&j.value, worker, token))
            else {
                return Err(lost("this worker does not hold this job"));
            };
            let mut next = job.value;
            next.lease = None;
            next.provenance.clone_from(&provenance);
            match &outcome {
                Ok(detail) => {
                    next.state = LabQueueState::Done;
                    next.finished_at = Some(now);
                    next.detail.clone_from(detail);
                }
                Err((retryable, reason)) => {
                    next.detail = Some(reason.clone());
                    if retries(&next, *retryable) {
                        let tried = usize::try_from(next.attempts).unwrap_or(usize::MAX);
                        let wait = RETRY_WAIT_SECONDS
                            .get(tried.saturating_sub(1))
                            .or_else(|| RETRY_WAIT_SECONDS.last())
                            .copied()
                            .unwrap_or_default();
                        next.state = LabQueueState::Queued;
                        next.not_before = Some(add(now, wait)?);
                        next.reported_at = None;
                    } else {
                        next.state = LabQueueState::Failed;
                        next.finished_at = Some(now);
                    }
                }
            }
            match self.jobs.update(&id.to_string(), job.revision, next).await {
                Ok(v) => {
                    let record = v.value.clone();
                    // Its records are written: settled here, or by the next sweep.
                    if !record.pending()
                        && let Err(e) = self.archive(&id.to_string(), v).await
                    {
                        tracing::warn!(job = %id, error = %e, "finished lab job not moved yet");
                    }
                    return Ok(record);
                }
                // A renewal or an upload wrote the job between the read and the write.
                Err(StoreError::Conflict { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(lost("the job kept changing; report again"))
    }

    /// Gives up a job that is not finished and has no report being recorded (a cancellation).
    /// The caller writes the records, then [`Self::settle`]s it.
    pub async fn give_up(
        &self,
        id: LabReplayId,
        reason: &str,
        now: Timestamp,
    ) -> Result<LabQueueJob, ApiError> {
        for _ in 0..RETRIES {
            let job = self.jobs.get(&id.to_string()).await?;
            let Some(job) = job.filter(|j| j.value.pending()) else {
                return Err(match self.get(id).await? {
                    Some(_) => lost("the job is already finished"),
                    None => ApiError::not_found("lab job"),
                });
            };
            if reported(&job.value, now) {
                return Err(lost(RECORDING));
            }
            let next = give_up_record(&job.value, reason.to_owned(), now);
            match self.jobs.update(&id.to_string(), job.revision, next).await {
                Ok(v) => return Ok(v.value),
                Err(StoreError::Conflict { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(lost("the job kept changing; try again"))
    }

    /// What no worker's call would do while none calls: gives up jobs that waited too long, puts
    /// lapsed ones back in the queue, and lists what a request left undone.
    pub async fn sweep(&self, now: Timestamp) -> Result<Swept, ApiError> {
        let mut swept = Swept::default();
        let jobs = self.jobs.scan(OPEN_SCAN).await?;
        for (key, job) in jobs {
            if !job.value.pending() {
                swept.unsettled.push(job.value);
                continue;
            }
            if job.value.held_back {
                if !recent(job.value.queued_at, now) {
                    swept.held_back.push(job.value);
                }
                continue;
            }
            if job.value.held(now) || writing(&job.value, now) {
                continue;
            }
            let lapsed = job.value.state == LabQueueState::Leased;
            let next = if expired(&job.value, now) {
                let days = MAX_WAIT_SECONDS / 86_400;
                give_up_record(
                    &job.value,
                    format!("no lab worker finished it within {days} days"),
                    now,
                )
            } else if lapsed && job.value.attempts >= MAX_ATTEMPTS {
                give_up_record(&job.value, lapsed_reason(), now)
            } else if lapsed {
                let mut next = job.value.clone();
                next.state = LabQueueState::Queued;
                next.lease = None;
                next.reported_at = None;
                next
            } else {
                continue;
            };
            match self.jobs.update(&key, job.revision, next).await {
                Ok(v) if v.value.pending() => swept.requeued.push(v.value),
                Ok(v) => swept.failed.push(v.value),
                Err(StoreError::Conflict { .. } | StoreError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(swept)
    }
}

#[cfg(test)]
mod tests {
    use rsh_base::{BoxFuture, TestEnv};
    use rsh_core::{ProfileRef, Sha256Digest};
    use serde::Serialize;

    use super::*;
    use crate::list::{ListQuery, PageOut};
    use crate::store::MemoryRepository;

    fn spec(seed: u8) -> LabJobSpec {
        LabJobSpec::Score {
            profile: ProfileRef::new("acme-portal", "1.0.0").unwrap(),
            bundle_sha256: Sha256Digest::of(&[seed]),
            corpora: Vec::new(),
        }
    }

    fn queue() -> (LabQueue, TestEnv) {
        (
            LabQueue::new(
                Arc::new(MemoryRepository::<LabQueueJob>::new(10_000)),
                Arc::new(MemoryRepository::<LabDoneJob>::new(10_000)),
                Arc::new(MemoryRepository::<LabSlot>::new(100)),
            ),
            TestEnv::new(1_800_000_000, 3),
        )
    }

    async fn put(q: &LabQueue, env: &TestEnv, seed: u8) -> LabReplayId {
        let id = LabReplayId::generate(env);
        q.enqueue(id, spec(seed), "user:dee".into(), Timestamp::now(env))
            .await
            .unwrap();
        id
    }

    #[tokio::test]
    async fn one_job_at_a_time_oldest_first() {
        let (q, env) = queue();
        let first = put(&q, &env, 1).await;
        env.advance(Duration::from_secs(1));
        let second = put(&q, &env, 2).await;
        let now = Timestamp::now(&env);
        let w = LabWorkerId::generate(&env);
        let other = LabWorkerId::generate(&env);
        let a = q.claim(w, "lab", &[], None, now, &env).await.unwrap();
        assert_eq!(a.job.as_ref().unwrap().id, first);
        // It holds one: no second job.
        let refused = q.claim(w, "lab", &[], None, now, &env).await.err().unwrap();
        assert_eq!(refused.code, ErrorCode::Conflict);
        // Another worker gets the next one, then nothing.
        let b = q.claim(other, "lab", &[], None, now, &env).await.unwrap();
        assert_eq!(b.job.as_ref().unwrap().id, second);
        assert!(
            q.claim(LabWorkerId::generate(&env), "lab", &[], None, now, &env)
                .await
                .unwrap()
                .job
                .is_none()
        );
    }

    #[tokio::test]
    async fn kinds_and_lease_bounds() {
        let (q, env) = queue();
        put(&q, &env, 1).await;
        let now = Timestamp::now(&env);
        let w = LabWorkerId::generate(&env);
        for bad in [0, MIN_LEASE_SECONDS - 1, MAX_LEASE_SECONDS + 1, u64::MAX] {
            let e = q
                .claim(w, "lab", &[], Some(bad), now, &env)
                .await
                .err()
                .unwrap();
            assert_eq!(e.code, ErrorCode::ValidationFailed, "{bad}");
        }
        let none = q
            .claim(w, "lab", &[LabJobKind::MissReplay], None, now, &env)
            .await
            .unwrap();
        assert!(none.job.is_none());
        assert!(
            q.claim(
                w,
                "lab",
                &[LabJobKind::Score],
                Some(MIN_LEASE_SECONDS),
                now,
                &env
            )
            .await
            .unwrap()
            .job
            .is_some()
        );
    }

    #[tokio::test]
    async fn a_lease_is_only_for_its_holder_and_lapses() {
        let (q, env) = queue();
        let id = put(&q, &env, 1).await;
        let now = Timestamp::now(&env);
        let w = LabWorkerId::generate(&env);
        let other = LabWorkerId::generate(&env);
        let c = q
            .claim(w, "lab", &[], Some(60), now, &env)
            .await
            .unwrap()
            .job
            .unwrap();
        assert!(q.held(id, other, &c.lease, now).await.is_err());
        assert!(q.held(id, w, "not the token", now).await.is_err());
        assert!(q.held(id, w, &c.lease, now).await.is_ok());
        // Renewal adds the length from now.
        env.advance(Duration::from_secs(50));
        let later = Timestamp::now(&env);
        let until = q.renew(id, w, &c.lease, later).await.unwrap();
        assert_eq!(until, add(later, 60).unwrap());
        // Past the lease, neither holding nor renewing works.
        env.advance(Duration::from_secs(61));
        let late = Timestamp::now(&env);
        assert!(q.held(id, w, &c.lease, late).await.is_err());
        assert!(q.renew(id, w, &c.lease, late).await.is_err());
        // Another worker takes it, and the first one's token is dead.
        let again = q
            .claim(other, "lab", &[], Some(60), late, &env)
            .await
            .unwrap()
            .job
            .unwrap();
        assert_eq!(again.id, id);
        assert_eq!(again.attempt, 2);
        assert!(q.held(id, w, &c.lease, late).await.is_err());
    }

    #[tokio::test]
    async fn renewals_stop_at_the_deadline() {
        let (q, env) = queue();
        let id = put(&q, &env, 1).await;
        let w = LabWorkerId::generate(&env);
        let c = q
            .claim(
                w,
                "lab",
                &[],
                Some(MAX_LEASE_SECONDS),
                Timestamp::now(&env),
                &env,
            )
            .await
            .unwrap()
            .job
            .unwrap();
        let mut last = c.lease_expires_at;
        // Renew every 20 minutes until the deadline refuses.
        for _ in 0..100 {
            env.advance(Duration::from_secs(1200));
            match q.renew(id, w, &c.lease, Timestamp::now(&env)).await {
                Ok(t) => last = t,
                Err(_) => break,
            }
        }
        let started = q.get(id).await.unwrap().unwrap().started_at.unwrap();
        assert!(last <= add(started, MAX_RUN_SECONDS).unwrap());
        assert!(
            q.renew(id, w, &c.lease, Timestamp::now(&env))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn retries_are_limited() {
        let (q, env) = queue();
        let id = put(&q, &env, 1).await;
        let w = LabWorkerId::generate(&env);
        for attempt in 1..=MAX_ATTEMPTS {
            let now = Timestamp::now(&env);
            let c = q
                .claim(w, "lab", &[], Some(60), now, &env)
                .await
                .unwrap()
                .job
                .unwrap();
            assert_eq!(c.attempt, attempt);
            let done = q
                .finish(
                    id,
                    w,
                    &c.lease,
                    Err((true, "the reference was busy".into())),
                    None,
                    now,
                )
                .await
                .unwrap();
            let expect = if attempt < MAX_ATTEMPTS {
                LabQueueState::Queued
            } else {
                LabQueueState::Failed
            };
            assert_eq!(done.state, expect);
            if attempt == MAX_ATTEMPTS {
                break;
            }
            // Not at once: the reason it failed gets time to pass.
            let wait = RETRY_WAIT_SECONDS[usize::try_from(attempt).unwrap() - 1];
            assert_eq!(done.not_before, Some(add(now, wait).unwrap()));
            env.advance(Duration::from_secs(wait - 1));
            let early = Timestamp::now(&env);
            assert!(q.waiting(early).await.unwrap().is_empty());
            let none = q.claim(w, "lab", &[], Some(60), early, &env).await.unwrap();
            assert!(none.job.is_none());
            env.advance(Duration::from_secs(1));
            let due = Timestamp::now(&env);
            assert_eq!(q.waiting(due).await.unwrap(), [LabJobKind::Score]);
        }
        assert!(
            q.claim(w, "lab", &[], None, Timestamp::now(&env), &env)
                .await
                .unwrap()
                .job
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_failure_that_cannot_help_is_not_retried() {
        let (q, env) = queue();
        let id = put(&q, &env, 1).await;
        let now = Timestamp::now(&env);
        let w = LabWorkerId::generate(&env);
        let c = q
            .claim(w, "lab", &[], None, now, &env)
            .await
            .unwrap()
            .job
            .unwrap();
        let done = q
            .finish(
                id,
                w,
                &c.lease,
                Err((false, "no such reference".into())),
                None,
                now,
            )
            .await
            .unwrap();
        assert_eq!(done.state, LabQueueState::Failed);
        // Finished: out of the open jobs, and still there to read.
        assert!(q.open().await.unwrap().is_empty());
        assert_eq!(q.all().await.unwrap().len(), 1);
        assert_eq!(
            q.get(id).await.unwrap().unwrap().state,
            LabQueueState::Failed
        );
        assert_eq!(done.detail.as_deref(), Some("no such reference"));
    }

    #[tokio::test]
    async fn lapsed_on_the_last_try_is_given_up() {
        let (q, env) = queue();
        let id = put(&q, &env, 1).await;
        let w = LabWorkerId::generate(&env);
        for _ in 0..MAX_ATTEMPTS {
            let c = q
                .claim(w, "lab", &[], Some(60), Timestamp::now(&env), &env)
                .await
                .unwrap();
            assert_eq!(c.job.unwrap().id, id);
            assert!(c.given_up.is_empty());
            env.advance(Duration::from_secs(61));
        }
        let c = q
            .claim(w, "lab", &[], Some(60), Timestamp::now(&env), &env)
            .await
            .unwrap();
        assert!(c.job.is_none());
        assert_eq!(c.given_up.len(), 1);
        assert_eq!(c.given_up[0].state, LabQueueState::Failed);
    }

    #[tokio::test]
    async fn the_queue_is_bounded() {
        let (q, env) = queue();
        for i in 0..MAX_PENDING_JOBS {
            put(&q, &env, (i % 250) as u8).await;
        }
        let id = LabReplayId::generate(&env);
        let e = q
            .enqueue(id, spec(1), "user:dee".into(), Timestamp::now(&env))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Unavailable);
    }

    /// A store that lets others run before each call, as one over a network does.
    struct Yielding<V>(MemoryRepository<V>);

    impl<V> Repository<V> for Yielding<V>
    where
        V: Clone + Serialize + serde::de::DeserializeOwned + Send + Sync + 'static,
    {
        fn get<'a>(
            &'a self,
            id: &'a str,
        ) -> BoxFuture<'a, Result<Option<Versioned<V>>, StoreError>> {
            Box::pin(async move {
                tokio::task::yield_now().await;
                self.0.get(id).await
            })
        }
        fn list<'a>(
            &'a self,
            query: &'a ListQuery,
        ) -> BoxFuture<'a, Result<PageOut<Keyed<V>>, StoreError>> {
            self.0.list(query)
        }
        fn insert<'a>(
            &'a self,
            id: &'a str,
            value: V,
        ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
            Box::pin(async move {
                tokio::task::yield_now().await;
                self.0.insert(id, value).await
            })
        }
        fn update<'a>(
            &'a self,
            id: &'a str,
            expected: u64,
            value: V,
        ) -> BoxFuture<'a, Result<Versioned<V>, StoreError>> {
            Box::pin(async move {
                tokio::task::yield_now().await;
                self.0.update(id, expected, value).await
            })
        }
        fn delete<'a>(
            &'a self,
            id: &'a str,
            expected: u64,
        ) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.delete(id, expected)
        }
        fn scan<'a>(&'a self, limit: usize) -> BoxFuture<'a, Result<Vec<Keyed<V>>, StoreError>> {
            Box::pin(async move {
                tokio::task::yield_now().await;
                self.0.scan(limit).await
            })
        }
    }

    #[tokio::test]
    async fn claims_made_at_once_by_one_worker_get_one_job() {
        let q = LabQueue::new(
            Arc::new(Yielding(MemoryRepository::<LabQueueJob>::new(100))),
            Arc::new(Yielding(MemoryRepository::<LabDoneJob>::new(100))),
            Arc::new(Yielding(MemoryRepository::<LabSlot>::new(100))),
        );
        let env = TestEnv::new(1_800_000_000, 3);
        for seed in 0..3 {
            put(&q, &env, seed).await;
        }
        let now = Timestamp::now(&env);
        let w = LabWorkerId::generate(&env);
        // Twice over: the slot is free the first time and released the second.
        for round in 0..2 {
            let claim = || q.claim(w, "lab", &[], Some(60), now, &env);
            let (a, b, c) = tokio::join!(claim(), claim(), claim());
            let got: Vec<_> = [a, b, c]
                .into_iter()
                .filter_map(|r| r.ok().and_then(|c| c.job))
                .collect();
            assert_eq!(got.len(), usize::from(round == 0), "round {round}");
        }
        let held = q.open().await.unwrap();
        let held = held.iter().filter(|(_, j)| j.value.held(now)).count();
        assert_eq!(held, 1);
    }

    #[tokio::test]
    async fn the_sweep_requeues_lapsed_jobs_and_gives_up_old_ones() {
        let (q, env) = queue();
        let id = put(&q, &env, 1).await;
        let w = LabWorkerId::generate(&env);
        q.claim(w, "lab", &[], Some(60), Timestamp::now(&env), &env)
            .await
            .unwrap();
        // A held job is left to its worker.
        let none = q.sweep(Timestamp::now(&env)).await.unwrap();
        assert!(none.failed.is_empty() && none.requeued.is_empty());
        env.advance(Duration::from_secs(61));
        let lapsed = q.sweep(Timestamp::now(&env)).await.unwrap();
        assert_eq!(lapsed.requeued.len(), 1);
        assert_eq!(lapsed.requeued[0].state, LabQueueState::Queued);
        assert!(lapsed.requeued[0].lease.is_none());
        env.advance(Duration::from_secs(MAX_WAIT_SECONDS));
        let now = Timestamp::now(&env);
        // Too old to be handed out, even before the sweep.
        assert!(q.waiting(now).await.unwrap().is_empty());
        let old = q.sweep(now).await.unwrap();
        assert_eq!(old.failed.len(), 1);
        assert_eq!(old.failed[0].id, id);
        assert!(q.open().await.unwrap().is_empty());
        assert_eq!(
            q.get(id).await.unwrap().unwrap().state,
            LabQueueState::Failed
        );
    }
}
