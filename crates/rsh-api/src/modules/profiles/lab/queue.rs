//! The job queue: what is waiting, who holds it and until when. One worker holds at most one
//! job; a job that is not renewed goes back to the queue until it has been tried
//! [`MAX_ATTEMPTS`] times. All state is in one repository, changed by compare-and-swap, so a
//! restarted server or a second instance sees the same queue.

use std::sync::Arc;
use std::time::Duration;

use rsh_base::Env;
use rsh_core::{Sha256Digest, Timestamp};

use super::model::{
    ClaimedJob, DEFAULT_LEASE_SECONDS, LabJobKind, LabJobSpec, LabLease, LabQueueJob,
    LabQueueState, MAX_ATTEMPTS, MAX_JOBS_KEPT, MAX_LEASE_SECONDS, MAX_PENDING_JOBS,
    MAX_RUN_SECONDS, MIN_LEASE_SECONDS,
};
use crate::auth::secret::{digest_eq, hash_secret, new_secret};
use crate::error::{ApiError, ErrorCode};
use crate::ids::{LabReplayId, LabWorkerId};
use crate::store::{Keyed, Repository, StoreError, Versioned};

/// The queue over a repository of jobs.
#[derive(Clone)]
pub struct LabQueue {
    jobs: Arc<dyn Repository<LabQueueJob>>,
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

fn add(t: Timestamp, seconds: u64) -> Result<Timestamp, ApiError> {
    t.checked_add(Duration::from_secs(seconds))
        .ok_or_else(ApiError::internal)
}

/// The refusal of a call that does not hold the job.
fn lost(detail: &'static str) -> ApiError {
    ApiError::new(ErrorCode::Conflict).detail(detail)
}

impl LabQueue {
    /// Over `jobs`.
    pub fn new(jobs: Arc<dyn Repository<LabQueueJob>>) -> Self {
        Self { jobs }
    }

    /// Up to `MAX_JOBS_KEPT` jobs.
    pub async fn all(&self) -> Result<Vec<Keyed<LabQueueJob>>, StoreError> {
        self.jobs.scan(MAX_JOBS_KEPT.saturating_mul(2)).await
    }

    /// One job.
    pub async fn get(&self, id: LabReplayId) -> Result<Option<Versioned<LabQueueJob>>, StoreError> {
        self.jobs.get(&id.to_string()).await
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
        let all = self.all().await?;
        if all.iter().filter(|(_, j)| j.value.pending()).count() >= MAX_PENDING_JOBS {
            return Err(ApiError::unavailable().detail("the lab queue is full"));
        }
        if all.len() >= MAX_JOBS_KEPT {
            let mut done: Vec<&Keyed<LabQueueJob>> =
                all.iter().filter(|(_, j)| !j.value.pending()).collect();
            done.sort_by_key(|(_, j)| j.value.finished_at.unwrap_or(j.value.queued_at));
            let excess = all.len().saturating_sub(MAX_JOBS_KEPT).saturating_add(1);
            for (key, job) in done.into_iter().take(excess) {
                match self.jobs.delete(key, job.revision).await {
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
            started_at: None,
            finished_at: None,
            detail: None,
            provenance: None,
            artifacts: Vec::new(),
        };
        Ok(self.jobs.insert(&id.to_string(), job).await?.value)
    }

    /// Hands the oldest job of a wanted kind to `worker`.
    pub async fn claim(
        &self,
        worker: LabWorkerId,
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
        let all = self.all().await?;
        if all.iter().any(|(_, j)| {
            j.value.held(now) && j.value.lease.as_ref().is_some_and(|l| l.worker == worker)
        }) {
            return Err(lost(
                "this worker already holds a job: report it or let its lease lapse",
            ));
        }
        let mut given_up = Vec::new();
        let mut open: Vec<Keyed<LabQueueJob>> = Vec::new();
        for (key, job) in all {
            let lapsed = job.value.state == LabQueueState::Leased && !job.value.held(now);
            if lapsed && job.value.attempts >= MAX_ATTEMPTS {
                let mut next = job.value.clone();
                next.state = LabQueueState::Failed;
                next.lease = None;
                next.finished_at = Some(now);
                next.detail = Some(format!(
                    "the lease lapsed on the last of {MAX_ATTEMPTS} tries"
                ));
                match self.jobs.update(&key, job.revision, next).await {
                    Ok(v) => given_up.push(v.value),
                    Err(StoreError::Conflict { .. } | StoreError::NotFound) => {}
                    Err(e) => return Err(e.into()),
                }
            } else if (job.value.state == LabQueueState::Queued || lapsed)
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

    /// The kinds a claim would find work for: queued jobs and lapsed leases (one that lapsed
    /// on its last try is given up by that claim). Changes nothing.
    pub async fn waiting(&self, now: Timestamp) -> Result<Vec<LabJobKind>, StoreError> {
        let all = self.all().await?;
        Ok(LabJobKind::ALL
            .iter()
            .copied()
            .filter(|kind| {
                all.iter().any(|(_, j)| {
                    let free = j.value.state == LabQueueState::Queued
                        || (j.value.state == LabQueueState::Leased && !j.value.held(now));
                    free && j.value.spec.kind() == *kind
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
        let job = self
            .get(id)
            .await?
            .ok_or_else(|| ApiError::not_found("lab job"))?;
        let token: Sha256Digest = hash_secret(token);
        let mine = job.value.state == LabQueueState::Leased
            && job
                .value
                .lease
                .as_ref()
                .is_some_and(|l| l.worker == worker && digest_eq(&l.token_sha256, &token));
        if !mine {
            return Err(lost("this worker does not hold this job"));
        }
        if !job.value.held(now) {
            return Err(lost("the lease lapsed"));
        }
        Ok(job)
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

    /// Ends the held job `job`: `Ok` when it is done, `Err(retryable)` when it could not be
    /// done. A retryable failure goes back to the queue while tries remain.
    pub async fn finish(
        &self,
        job: &Versioned<LabQueueJob>,
        outcome: Result<(), (bool, String)>,
        provenance: Option<super::model::LabProvenance>,
        now: Timestamp,
    ) -> Result<Versioned<LabQueueJob>, ApiError> {
        let mut next = job.value.clone();
        next.lease = None;
        next.provenance = provenance;
        match outcome {
            Ok(()) => {
                next.state = LabQueueState::Done;
                next.finished_at = Some(now);
                next.detail = None;
            }
            Err((retryable, reason)) => {
                next.detail = Some(reason);
                if retryable && next.attempts < MAX_ATTEMPTS {
                    next.state = LabQueueState::Queued;
                } else {
                    next.state = LabQueueState::Failed;
                    next.finished_at = Some(now);
                }
            }
        }
        self.jobs
            .update(&next.id.to_string(), job.revision, next.clone())
            .await
            .map_err(|e| match e {
                StoreError::Conflict { .. } => lost("the job changed; its result was not taken"),
                e => e.into(),
            })
    }

    /// Puts a finished job back as it was leased, when its result could not be written: the
    /// lease lapses and it is tried again.
    pub async fn reopen(
        &self,
        finished: &Versioned<LabQueueJob>,
        leased: LabQueueJob,
    ) -> Result<(), ApiError> {
        self.jobs
            .update(&leased.id.to_string(), finished.revision, leased.clone())
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rsh_base::TestEnv;
    use rsh_core::{ProfileRef, Sha256Digest};

    use super::*;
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
            LabQueue::new(Arc::new(MemoryRepository::<LabQueueJob>::new(10_000))),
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
        let a = q.claim(w, &[], None, now, &env).await.unwrap();
        assert_eq!(a.job.as_ref().unwrap().id, first);
        // It holds one: no second job.
        let refused = q.claim(w, &[], None, now, &env).await.err().unwrap();
        assert_eq!(refused.code, ErrorCode::Conflict);
        // Another worker gets the next one, then nothing.
        let b = q.claim(other, &[], None, now, &env).await.unwrap();
        assert_eq!(b.job.as_ref().unwrap().id, second);
        assert!(
            q.claim(LabWorkerId::generate(&env), &[], None, now, &env)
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
            let e = q.claim(w, &[], Some(bad), now, &env).await.err().unwrap();
            assert_eq!(e.code, ErrorCode::ValidationFailed, "{bad}");
        }
        let none = q
            .claim(w, &[LabJobKind::MissReplay], None, now, &env)
            .await
            .unwrap();
        assert!(none.job.is_none());
        assert!(
            q.claim(w, &[LabJobKind::Score], Some(MIN_LEASE_SECONDS), now, &env)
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
            .claim(w, &[], Some(60), now, &env)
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
            .claim(other, &[], Some(60), late, &env)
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
            .claim(w, &[], Some(MAX_LEASE_SECONDS), Timestamp::now(&env), &env)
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
        let started = q.get(id).await.unwrap().unwrap().value.started_at.unwrap();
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
                .claim(w, &[], Some(60), now, &env)
                .await
                .unwrap()
                .job
                .unwrap();
            assert_eq!(c.attempt, attempt);
            let held = q.held(id, w, &c.lease, now).await.unwrap();
            let done = q
                .finish(&held, Err((true, "the reference was busy".into())), None, now)
                .await
                .unwrap();
            let expect = if attempt < MAX_ATTEMPTS {
                LabQueueState::Queued
            } else {
                LabQueueState::Failed
            };
            assert_eq!(done.value.state, expect);
        }
        assert!(
            q.claim(w, &[], None, Timestamp::now(&env), &env)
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
            .claim(w, &[], None, now, &env)
            .await
            .unwrap()
            .job
            .unwrap();
        let held = q.held(id, w, &c.lease, now).await.unwrap();
        let done = q
            .finish(&held, Err((false, "no such reference".into())), None, now)
            .await
            .unwrap();
        assert_eq!(done.value.state, LabQueueState::Failed);
        assert_eq!(done.value.detail.as_deref(), Some("no such reference"));
    }

    #[tokio::test]
    async fn lapsed_on_the_last_try_is_given_up() {
        let (q, env) = queue();
        let id = put(&q, &env, 1).await;
        let w = LabWorkerId::generate(&env);
        for _ in 0..MAX_ATTEMPTS {
            let c = q
                .claim(w, &[], Some(60), Timestamp::now(&env), &env)
                .await
                .unwrap();
            assert_eq!(c.job.unwrap().id, id);
            assert!(c.given_up.is_empty());
            env.advance(Duration::from_secs(61));
        }
        let c = q
            .claim(w, &[], Some(60), Timestamp::now(&env), &env)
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
}
