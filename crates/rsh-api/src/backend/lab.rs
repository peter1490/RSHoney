//! The fidelity lab's ports over the API's own records: replays go to the lab job queue that
//! `rsh-lab serve` takes from, scorecards, diffs and session evidence are what its results
//! wrote. Nothing here connects to the lab: the worker connects to the API.

use std::sync::Arc;

use rsh_base::{BoxFuture, Env};
use rsh_core::ports::ObjectStore;
use rsh_core::{ProfileRef, SessionId, Timestamp};

use crate::error::ApiError;
use crate::ids::LabReplayId;
use crate::modules::profiles::lab::model::{
    LabJobSpec, LabQueueJob, LabSessionRecord, LabWorkerKey,
};
use crate::modules::profiles::lab::queue::{LabDoneJob, LabQueue, LabSlot};
use crate::modules::profiles::lab::{worker_last_seen, worker_registered};
use crate::modules::profiles::model::{DiffReport, LabJob, Miss, Scorecard};
use crate::modules::profiles::ports::FidelityLab;
use crate::modules::sessions::actions::{LabReplayQueue, LabReplayRequest};
use crate::modules::sessions::evidence::{
    LabEvidence, LabReplayResult, LabReplayStatus, StoredReference,
};
use crate::store::{Repository, StoreError};

/// [`FidelityLab`], [`LabReplayQueue`] and [`LabEvidence`] over the lab's records.
pub struct StoreLab {
    /// The open jobs.
    pub jobs: Arc<dyn Repository<LabQueueJob>>,
    /// The finished jobs.
    pub done: Arc<dyn Repository<LabDoneJob>>,
    /// What each worker holds.
    pub slots: Arc<dyn Repository<LabSlot>>,
    /// Worker keys: without a usable one nothing is queued.
    pub workers: Arc<dyn Repository<LabWorkerKey>>,
    /// Misses (a replay takes the protocol of its miss).
    pub misses: Arc<dyn Repository<Miss>>,
    /// Session lab evidence.
    pub sessions: Arc<dyn Repository<LabSessionRecord>>,
    /// Latest scorecard per version.
    pub scores: Arc<dyn Repository<Scorecard>>,
    /// Latest diff per version.
    pub diffs: Arc<dyn Repository<DiffReport>>,
    /// Where reference answers are.
    pub objects: Arc<dyn ObjectStore>,
    /// Clock.
    pub env: Arc<dyn Env>,
}

impl StoreLab {
    fn now(&self) -> Timestamp {
        Timestamp::now(self.env.as_ref())
    }

    fn queue(&self) -> LabQueue {
        LabQueue::new(self.jobs.clone(), self.done.clone(), self.slots.clone())
    }

    async fn registered(&self) -> Result<bool, StoreError> {
        worker_registered(self.workers.as_ref(), self.now()).await
    }

    /// Jobs replaying `session`, oldest first.
    async fn session_jobs(&self, session: SessionId) -> Result<Vec<LabQueueJob>, StoreError> {
        let mut jobs: Vec<LabQueueJob> = self
            .queue()
            .open()
            .await?
            .into_iter()
            .map(|(_, v)| v.value)
            .filter(|j| {
                matches!(&j.spec, LabJobSpec::SessionReplay { session: s, .. } if *s == session)
            })
            .collect();
        jobs.sort_by_key(|j| (j.queued_at, j.id));
        Ok(jobs)
    }
}

impl FidelityLab for StoreLab {
    fn scorecard<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<Scorecard>, ApiError>> {
        Box::pin(async move {
            Ok(self
                .scores
                .get(&profile.to_string())
                .await?
                .map(|v| v.value))
        })
    }

    fn diff<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<DiffReport>, ApiError>> {
        Box::pin(async move { Ok(self.diffs.get(&profile.to_string()).await?.map(|v| v.value)) })
    }

    fn enqueue_replay(&self, job: LabJob) -> BoxFuture<'_, Result<LabJob, ApiError>> {
        Box::pin(async move {
            let miss = self
                .misses
                .get(&job.miss.to_string())
                .await?
                .ok_or_else(|| ApiError::not_found("miss"))?;
            let spec = LabJobSpec::MissReplay {
                miss: job.miss,
                profile: job.profile.clone(),
                reference: job.reference.clone(),
                protocol: miss.value.request.protocol,
                request_sha256: job.request_sha256,
            };
            self.queue()
                .enqueue_held_back(job.id, spec, job.queued_by.clone(), job.queued_at)
                .await?;
            Ok(job)
        })
    }

    fn release_replay(&self, job: LabReplayId) -> BoxFuture<'_, Result<(), ApiError>> {
        Box::pin(async move { self.queue().release(job).await })
    }

    fn drop_replay(&self, job: LabReplayId) -> BoxFuture<'_, Result<(), ApiError>> {
        Box::pin(async move {
            let queue = self.queue();
            queue
                .give_up(job, "it was not written on its miss", self.now())
                .await?;
            // No record names it: nothing to write before it is settled.
            queue.settle(job).await?;
            Ok(())
        })
    }

    fn available(&self) -> BoxFuture<'_, Result<bool, ApiError>> {
        Box::pin(async move { Ok(self.registered().await?) })
    }

    fn worker_last_seen(&self) -> BoxFuture<'_, Result<Option<Timestamp>, ApiError>> {
        Box::pin(async move { Ok(worker_last_seen(self.workers.as_ref(), self.now()).await?) })
    }
}

impl LabReplayQueue for StoreLab {
    fn enqueue(&self, req: LabReplayRequest) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let spec = LabJobSpec::SessionReplay {
                session: req.session,
                profile: req.profile,
                reference: None,
                requests: req.requests,
            };
            self.queue()
                .enqueue(req.id, spec, req.requested_by, req.requested_at)
                .await
                .map(drop)
                .map_err(|e| format!("lab job queue: {}", e.code.as_str()))
        })
    }

    fn for_session(
        &self,
        session: SessionId,
        max: usize,
    ) -> BoxFuture<'_, Result<Vec<LabReplayRequest>, String>> {
        Box::pin(async move {
            let now = self.now();
            let jobs = self
                .session_jobs(session)
                .await
                .map_err(|e| e.to_string())?;
            Ok(jobs
                .into_iter()
                // Waiting: queued, or held by a worker whose lease lapsed.
                .filter(|j| !j.held(now))
                .filter_map(|j| match j.spec {
                    LabJobSpec::SessionReplay {
                        profile, requests, ..
                    } => Some(LabReplayRequest {
                        id: j.id,
                        session,
                        decoy_id: None,
                        profile,
                        transactions: requests.iter().map(|r| r.transaction).collect(),
                        requested_by: j.queued_by,
                        requested_at: j.queued_at,
                        reason: None,
                        requests,
                    }),
                    _ => None,
                })
                .take(max)
                .collect())
        })
    }

    fn available(&self) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async move { self.registered().await.map_err(|e| e.to_string()) })
    }

    fn worker_last_seen(&self) -> BoxFuture<'_, Result<Option<Timestamp>, String>> {
        Box::pin(async move {
            worker_last_seen(self.workers.as_ref(), self.now())
                .await
                .map_err(|e| e.to_string())
        })
    }
}

impl LabEvidence for StoreLab {
    fn references(
        &self,
        session: SessionId,
        max: usize,
    ) -> BoxFuture<'_, Result<Vec<StoredReference>, StoreError>> {
        Box::pin(async move {
            let Some(record) = self.sessions.get(&session.to_string()).await? else {
                return Ok(Vec::new());
            };
            let mut out = Vec::new();
            for r in record.value.references.into_iter().take(max) {
                let bytes = self
                    .objects
                    .get(&r.sha256)
                    .await
                    .map_err(|e| StoreError::Unavailable(format!("lab answer: {e}")))?;
                // An answer that retention removed is not listed.
                let Some(bytes) = bytes else { continue };
                out.push(StoredReference {
                    transaction: r.transaction,
                    reference: r.reference,
                    patched: r.patched,
                    captured_at: r.captured_at,
                    lab_replay: Some(r.lab_replay),
                    bytes,
                    full_length: r.truncated.then_some(r.length),
                    decoy_response_sha256: r.decoy_response_sha256,
                    comparison: r.comparison,
                    differences: r.differences,
                });
            }
            Ok(out)
        })
    }

    fn replays(
        &self,
        session: SessionId,
        max: usize,
    ) -> BoxFuture<'_, Result<Vec<LabReplayResult>, StoreError>> {
        Box::pin(async move {
            let now = self.now();
            let mut out: Vec<LabReplayResult> = self
                .session_jobs(session)
                .await?
                .into_iter()
                .filter(|j| j.held(now))
                .rev()
                .map(|j| LabReplayResult {
                    id: j.id,
                    status: LabReplayStatus::Running,
                    requested_by: Some(j.queued_by),
                    requested_at: Some(j.queued_at),
                    worker: j.worker,
                    started_at: j.started_at,
                    completed_at: None,
                    references: Vec::new(),
                    transactions: Vec::new(),
                    reference_misbehaved: None,
                    detail: None,
                    provenance: None,
                })
                .collect();
            if let Some(record) = self.sessions.get(&session.to_string()).await? {
                let running: Vec<_> = out.iter().map(|r| r.id).collect();
                out.extend(
                    record
                        .value
                        .replays
                        .into_iter()
                        .filter(|r| !running.contains(&r.id)),
                );
            }
            out.truncate(max);
            Ok(out)
        })
    }
}
